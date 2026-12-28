//! Live usage and backups of OCD servers.
//!
//! Usage comes straight from the node (Wings), backups from the panel's client API. The
//! dashboard refreshes its figures every few seconds, so the address and token of a node and the
//! node of a server are remembered for a few minutes instead of asking the panel each time.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::ocd_engine::{OcdEngine, PelicanServerAttributes};
use crate::{ConnectorError, ConnectorResult};

const REMEMBER: Duration = Duration::from_secs(300);
/// A page is waiting for these figures: give up long before the client's general timeout.
const NODE_TIMEOUT: Duration = Duration::from_secs(6);
const MIB: i64 = 1024 * 1024;

/// What a node reports about one server right now.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServerUsage {
    /// `running`, `starting`, `stopping` or `offline`.
    pub state: String,
    /// 100 = one full core.
    pub cpu_percent: f64,
    pub memory_bytes: i64,
    pub disk_bytes: i64,
    /// Counters since the container started.
    pub network_rx_bytes: i64,
    pub network_tx_bytes: i64,
    pub uptime_seconds: i64,
}

/// Where a server runs and what it may use. A limit of 0 means "no limit".
#[derive(Debug, Clone, PartialEq)]
pub struct ServerLink {
    pub uuid: String,
    pub node: i64,
    pub cpu_limit_percent: i64,
    pub memory_limit_bytes: i64,
    pub disk_limit_bytes: i64,
    pub backup_limit: i64,
}

#[derive(Debug, Clone)]
struct NodeLink {
    base: String,
    token: String,
}

type Remembered<T> = OnceLock<Mutex<HashMap<(String, i64), (Instant, T)>>>;
static NODES: Remembered<NodeLink> = OnceLock::new();
static SERVERS: Remembered<ServerLink> = OnceLock::new();

fn recall<T: Clone>(store: &Remembered<T>, panel: &str, id: i64) -> Option<T> {
    let map = store.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner());
    map.get(&(panel.to_string(), id)).filter(|(at, _)| at.elapsed() < REMEMBER).map(|(_, v)| v.clone())
}

fn remember<T>(store: &Remembered<T>, panel: &str, id: i64, value: T) {
    let mut map = store.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner());
    map.retain(|_, (at, _)| at.elapsed() < REMEMBER);
    map.insert((panel.to_string(), id), (Instant::now(), value));
}

fn forget<T>(store: &Remembered<T>, panel: &str, id: i64) {
    let mut map = store.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner());
    map.remove(&(panel.to_string(), id));
}

/// Reads one server from Wings' answer (`GET /api/servers` and `GET /api/servers/{uuid}`).
pub fn parse_usage(server: &Value) -> ServerUsage {
    let number = |path: &str| server.pointer(path).and_then(Value::as_f64).filter(|n| *n > 0.0).unwrap_or(0.0);
    let state = server
        .get("state")
        .or_else(|| server.pointer("/utilization/state"))
        .and_then(Value::as_str)
        .unwrap_or("offline")
        .to_string();
    let on = state != "offline";
    let live = |path: &str| if on { number(path) } else { 0.0 };
    ServerUsage {
        cpu_percent: (live("/utilization/cpu_absolute") * 10.0).round() / 10.0,
        memory_bytes: live("/utilization/memory_bytes") as i64,
        disk_bytes: number("/utilization/disk_bytes") as i64,
        network_rx_bytes: live("/utilization/network/rx_bytes") as i64,
        network_tx_bytes: live("/utilization/network/tx_bytes") as i64,
        uptime_seconds: (live("/utilization/uptime") / 1000.0) as i64,
        state,
    }
}

/// A backup as the panel lists it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServerBackup {
    pub uuid: Uuid,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub bytes: i64,
    #[serde(default)]
    pub is_successful: bool,
    #[serde(default)]
    pub is_locked: bool,
    #[serde(default)]
    pub is_scheduled: bool,
    pub created_at: String,
    /// Empty while the backup is still being made.
    #[serde(default)]
    pub completed_at: Option<String>,
}

/// The name of the schedule that makes the daily backup. Schedules a customer made in the panel
/// have other names and are never touched.
pub(crate) const DAILY: &str = "VaultScope daily backup";

/// The backup a server makes of itself once a day.
#[derive(Debug, Clone, PartialEq)]
pub struct DailyBackup {
    pub schedule: i64,
    pub active: bool,
    pub next_at: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum PanelError {
    #[error("no client API key is set for the panel")]
    NotConfigured,
    #[error("the panel refused the client API key")]
    Refused,
    #[error("not found")]
    NotFound,
    /// The server is being installed, restored or moved.
    #[error("the server is busy")]
    Busy,
    /// The panel allows only a few backups or restores in a short time.
    #[error("too many in a short time")]
    TooSoon { retry_after_seconds: Option<u64> },
    #[error("all backup slots are used")]
    LimitReached,
    /// The panel can't do this with this file, for example because it is too large to be edited.
    #[error("not possible with this file: {0}")]
    File(String),
    /// Commands reach only a server that runs.
    #[error("the server is off")]
    Offline,
    #[error(transparent)]
    Panel(#[from] ConnectorError),
}

pub(crate) enum ClientBody {
    Json(Value),
    /// The contents of a file.
    Raw(Vec<u8>),
}

impl OcdEngine {
    async fn node_link(&self, node: i64) -> ConnectorResult<NodeLink> {
        if let Some(link) = recall(&NODES, &self.pelican_url, node) {
            return Ok(link);
        }
        let (info, config) = tokio::try_join!(self.get_node(node), self.get_node_configuration(node))?;
        let word = |name: &str| info.get(name).and_then(Value::as_str);
        let host = word("fqdn").ok_or_else(|| ConnectorError::Api(format!("node {node} has no address")))?;
        let port = info.get("daemon_listen").and_then(Value::as_i64).unwrap_or(8080);
        let token = config.get("token").and_then(Value::as_str).ok_or(ConnectorError::AuthFailed)?;
        let link = NodeLink {
            base: format!("{}://{}:{}", word("scheme").unwrap_or("https"), host, port),
            token: token.to_string(),
        };
        remember(&NODES, &self.pelican_url, node, link.clone());
        Ok(link)
    }

    /// Where a server runs and what it may use.
    pub async fn server_link(&self, server: i64) -> ConnectorResult<ServerLink> {
        if let Some(link) = recall(&SERVERS, &self.pelican_url, server) {
            return Ok(link);
        }
        let srv = self.get_server(server).await?;
        let number = |from: &Value, name: &str| from.get(name).and_then(Value::as_i64).unwrap_or(0).max(0);
        let link = ServerLink {
            uuid: srv.uuid,
            node: srv.node,
            cpu_limit_percent: number(&srv.limits, "cpu"),
            memory_limit_bytes: number(&srv.limits, "memory") * MIB,
            disk_limit_bytes: number(&srv.limits, "disk") * MIB,
            backup_limit: number(&srv.feature_limits, "backups"),
        };
        remember(&SERVERS, &self.pelican_url, server, link.clone());
        Ok(link)
    }

    /// How the panel runs a server, and its ports, the main one first.
    pub async fn server_with_ports(&self, server: i64) -> ConnectorResult<(PelicanServerAttributes, Vec<i32>)> {
        let answer: Value = self.app_request_json(reqwest::Method::GET, &format!("/servers/{server}?include=allocations"), None).await?;
        let all = answer.pointer("/attributes/relationships/allocations/data").and_then(Value::as_array).cloned().unwrap_or_default();
        let srv: PelicanServerAttributes = serde_json::from_value(answer.get("attributes").cloned().unwrap_or_default()).map_err(|e| ConnectorError::Api(format!("server {server} can't be read: {e}")))?;
        let mut ports: Vec<(bool, i32)> = all
            .iter()
            .filter_map(|a| a.get("attributes"))
            .filter_map(|a| Some((a.get("id").and_then(Value::as_i64) != srv.allocation, i32::try_from(a.get("port")?.as_i64()?).ok()?)))
            .collect();
        ports.sort_unstable();
        ports.dedup();
        Ok((srv, ports.into_iter().map(|(_, port)| port).collect()))
    }

    /// Asks a node. A refused token was changed on the panel: it is fetched again once.
    async fn ask_node(&self, node: i64, path: &str) -> ConnectorResult<Value> {
        for last in [false, true] {
            let link = self.node_link(node).await?;
            let resp = self
                .client
                .get(format!("{}{}", link.base, path))
                .timeout(NODE_TIMEOUT)
                .header("Accept", "application/json")
                .header("Authorization", format!("Bearer {}", link.token))
                .send()
                .await?;
            match resp.status() {
                s if s.is_success() => return Ok(resp.json().await?),
                StatusCode::NOT_FOUND => return Err(ConnectorError::NotFound(path.to_string())),
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                    forget(&NODES, &self.pelican_url, node);
                    if last {
                        return Err(ConnectorError::AuthFailed);
                    }
                }
                s => return Err(ConnectorError::Api(format!("node {node} answered {s} for {path}"))),
            }
        }
        Err(ConnectorError::AuthFailed)
    }

    /// What a server uses right now, with the limits of its plan.
    pub async fn server_usage(&self, server: i64) -> ConnectorResult<(ServerUsage, ServerLink)> {
        let link = self.server_link(server).await?;
        match self.ask_node(link.node, &format!("/api/servers/{}", link.uuid)).await {
            // The server may have moved to another node since we last looked.
            Err(ConnectorError::NotFound(_)) => {
                forget(&SERVERS, &self.pelican_url, server);
                let link = self.server_link(server).await?;
                let answer = self.ask_node(link.node, &format!("/api/servers/{}", link.uuid)).await?;
                Ok((parse_usage(&answer), link))
            }
            answer => Ok((parse_usage(&answer?), link)),
        }
    }

    /// What every server on every node uses, by the server's full id, and the nodes that didn't answer.
    pub async fn usage_of_all_servers(&self) -> ConnectorResult<(Vec<(String, ServerUsage)>, Vec<i64>)> {
        let (mut out, mut silent) = (Vec::new(), Vec::new());
        for node in self.list_nodes().await?.iter().filter_map(|n| n.get("id").and_then(Value::as_i64)) {
            match self.ask_node(node, "/api/servers").await {
                Ok(answer) => {
                    for server in answer.as_array().into_iter().flatten() {
                        if let Some(uuid) = server.pointer("/configuration/uuid").and_then(Value::as_str) {
                            out.push((uuid.to_string(), parse_usage(server)));
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!("Usage of node {} is not available: {}", node, e);
                    silent.push(node);
                }
            }
        }
        Ok((out, silent))
    }

    /// Backups need a client API key that belongs to an administrator of the panel.
    pub fn can_manage_backups(&self) -> bool {
        self.is_live_pelican() && self.pelican_client_api_key.is_some()
    }

    pub(crate) async fn ask_client_api(
        &self,
        method: Method,
        server_identifier: &str,
        path: &str,
        body: Option<Value>,
    ) -> Result<Value, PanelError> {
        let answer = self.send_client_api(method, server_identifier, path, &[], body.map(ClientBody::Json)).await?;
        Ok(serde_json::from_slice(&answer).unwrap_or(Value::Null))
    }

    /// One request to the panel's client API. The answer is given back as it came.
    pub(crate) async fn send_client_api(
        &self,
        method: Method,
        server_identifier: &str,
        path: &str,
        query: &[(&str, &str)],
        body: Option<ClientBody>,
    ) -> Result<Vec<u8>, PanelError> {
        let key = self.pelican_client_api_key.as_deref().ok_or(PanelError::NotConfigured)?;
        if self.pelican_url.is_empty() {
            return Err(PanelError::NotConfigured);
        }
        if server_identifier.is_empty()
            || server_identifier.len() > 64
            || !server_identifier.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(PanelError::NotFound);
        }
        let mut req = self
            .client
            .request(method, format!("{}/api/client/servers/{}{}", self.pelican_url, server_identifier, path))
            .header("Accept", "application/json")
            .header("Authorization", format!("Bearer {key}"));
        if !query.is_empty() {
            req = req.query(query);
        }
        req = match body {
            Some(ClientBody::Json(value)) => req.json(&value),
            Some(ClientBody::Raw(bytes)) => req.header("Content-Type", "application/octet-stream").body(bytes),
            None => req,
        };
        let resp = req.send().await.map_err(ConnectorError::from)?;
        let status = resp.status();
        let retry_after_seconds =
            resp.headers().get("retry-after").and_then(|v| v.to_str().ok()).and_then(|v| v.trim().parse().ok());
        let bytes = resp.bytes().await.map_err(ConnectorError::from)?;
        if status.is_success() {
            return Ok(bytes.to_vec());
        }
        let answer: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        let code = answer.pointer("/errors/0/code").and_then(Value::as_str).unwrap_or("");
        let detail = answer.pointer("/errors/0/detail").and_then(Value::as_str).unwrap_or("");
        Err(match status {
            StatusCode::NOT_FOUND => PanelError::NotFound,
            StatusCode::CONFLICT => PanelError::Busy,
            StatusCode::TOO_MANY_REQUESTS => PanelError::TooSoon { retry_after_seconds },
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => PanelError::Refused,
            _ if code.contains("TooManyBackups") => PanelError::LimitReached,
            StatusCode::BAD_GATEWAY if path == "/command" => PanelError::Offline,
            StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY if path.starts_with("/files") => PanelError::File(detail.to_string()),
            _ => PanelError::Panel(ConnectorError::Api(format!("panel answered {status} ({code}): {detail}"))),
        })
    }

    /// All backups of a server, newest first.
    pub async fn list_backups(&self, server_identifier: &str) -> Result<Vec<ServerBackup>, PanelError> {
        let mut all: Vec<ServerBackup> = Vec::new();
        for page in 1..=10 {
            let answer = self
                .ask_client_api(Method::GET, server_identifier, &format!("/backups?per_page=50&page={page}"), None)
                .await?;
            let rows = answer.get("data").and_then(Value::as_array).cloned().unwrap_or_default();
            all.extend(
                rows.iter()
                    .filter_map(|row| row.get("attributes"))
                    .filter_map(|b| serde_json::from_value(b.clone()).ok()),
            );
            let pages = answer.pointer("/meta/pagination/total_pages").and_then(Value::as_i64).unwrap_or(1);
            if page >= pages {
                break;
            }
        }
        all.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        Ok(all)
    }

    /// Starts a backup. It is made in the background: `completed_at` is set once it is done.
    pub async fn create_backup(&self, server_identifier: &str, name: Option<&str>) -> Result<ServerBackup, PanelError> {
        let answer = self
            .ask_client_api(Method::POST, server_identifier, "/backups", Some(json!({ "name": name, "is_locked": false })))
            .await?;
        serde_json::from_value(answer.get("attributes").cloned().unwrap_or_default())
            .map_err(|e| PanelError::Panel(ConnectorError::Api(format!("unreadable backup from the panel: {e}"))))
    }

    /// Puts the files of a backup back. The panel stops the server for it and leaves it stopped.
    /// With `replace_all`, files that are not in the backup are deleted.
    pub async fn restore_backup(&self, server_identifier: &str, backup: Uuid, replace_all: bool) -> Result<(), PanelError> {
        self.ask_client_api(
            Method::POST,
            server_identifier,
            &format!("/backups/{backup}/restore"),
            Some(json!({ "truncate": replace_all })),
        )
        .await
        .map(|_| ())
    }

    pub async fn delete_backup(&self, server_identifier: &str, backup: Uuid) -> Result<(), PanelError> {
        self.ask_client_api(Method::DELETE, server_identifier, &format!("/backups/{backup}"), None).await.map(|_| ())
    }

    /// The daily backup of a server, if it was switched on.
    pub async fn daily_backup(&self, server_identifier: &str) -> Result<Option<DailyBackup>, PanelError> {
        let answer = self.ask_client_api(Method::GET, server_identifier, "/schedules", None).await?;
        Ok(answer
            .get("data")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|row| row.get("attributes"))
            .filter(|s| s.get("name").and_then(Value::as_str) == Some(DAILY))
            // Without its task it would run and do nothing.
            .filter(|s| {
                s.pointer("/relationships/tasks/data").and_then(Value::as_array).is_none_or(|tasks| !tasks.is_empty())
            })
            .find_map(|s| {
                Some(DailyBackup {
                    schedule: s.get("id").and_then(Value::as_i64)?,
                    active: s.get("is_active").and_then(Value::as_bool).unwrap_or(true),
                    next_at: s.get("next_run_at").and_then(Value::as_str).map(str::to_string),
                })
            }))
    }

    /// Switches the daily backup on, at `minute` of the day (Europe/Berlin), or off. When all slots
    /// are used, the panel deletes the oldest backup that isn't locked before it makes the new one.
    pub async fn set_daily_backup(&self, server_identifier: &str, minute: Option<u32>) -> Result<(), PanelError> {
        // Also one without its task: what is left of a failed attempt.
        let answer = self.ask_client_api(Method::GET, server_identifier, "/schedules", None).await?;
        let old = answer.get("data").and_then(Value::as_array).cloned().unwrap_or_default();
        for schedule in old.iter().filter_map(|row| row.get("attributes")) {
            if let (Some(DAILY), Some(id)) =
                (schedule.get("name").and_then(Value::as_str), schedule.get("id").and_then(Value::as_i64))
            {
                self.ask_client_api(Method::DELETE, server_identifier, &format!("/schedules/{id}"), None).await?;
            }
        }
        let Some(minute) = minute else { return Ok(()) };
        let made = self
            .ask_client_api(
                Method::POST,
                server_identifier,
                "/schedules",
                Some(json!({
                    "name": DAILY, "minute": (minute % 60).to_string(), "hour": (minute / 60 % 24).to_string(),
                    "day_of_month": "*", "month": "*", "day_of_week": "*",
                    "timezone": "Europe/Berlin", "is_active": true, "only_when_online": false,
                })),
            )
            .await?;
        let id = made
            .pointer("/attributes/id")
            .and_then(Value::as_i64)
            .ok_or_else(|| PanelError::Panel(ConnectorError::Api("unreadable schedule from the panel".into())))?;
        let task = json!({ "action": "backup", "payload": "", "time_offset": 0, "continue_on_failure": false });
        if let Err(e) =
            self.ask_client_api(Method::POST, server_identifier, &format!("/schedules/{id}/tasks"), Some(task)).await
        {
            let _ = self.ask_client_api(Method::DELETE, server_identifier, &format!("/schedules/{id}"), None).await;
            return Err(e);
        }
        Ok(())
    }

    /// A download address for a finished backup. It works once and only for some minutes.
    pub async fn backup_download_url(&self, server_identifier: &str, backup: Uuid) -> Result<String, PanelError> {
        let answer = self
            .ask_client_api(Method::GET, server_identifier, &format!("/backups/{backup}/download"), None)
            .await?;
        answer
            .pointer("/attributes/url")
            .and_then(Value::as_str)
            .filter(|url| url.starts_with("https://") || url.starts_with("http://"))
            .map(str::to_string)
            .ok_or_else(|| PanelError::Panel(ConnectorError::Api("no download address from the panel".into())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::{Path, State};
    use axum::http::{HeaderMap, StatusCode as Code};
    use axum::response::IntoResponse;
    use axum::routing::{delete, get, post};
    use axum::{Json, Router};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    const SERVER: &str = "1a2b3c4d-0000-4000-8000-000000000001";

    #[derive(Default)]
    struct Seen {
        panel: AtomicUsize,
        node: AtomicUsize,
        schedules: Mutex<Vec<Value>>,
    }

    fn wings_server(state: &str) -> Value {
        json!({
            "state": state, "is_suspended": false,
            "utilization": {
                "memory_bytes": 536870912u64, "memory_limit_bytes": 1073741824u64, "cpu_absolute": 37.4567,
                "network": { "rx_bytes": 1200, "tx_bytes": 3400 }, "uptime": 93500, "state": state, "disk_bytes": 2147483648u64
            },
            "configuration": { "uuid": SERVER }
        })
    }

    /// A panel and a node in one: the panel says the node lives at the same address.
    async fn panel(token: &'static str) -> (OcdEngine, Arc<Seen>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Seen::default());
        let node = json!({ "id": 7, "name": "fsn1", "fqdn": "127.0.0.1", "scheme": "http", "daemon_listen": port });
        let one = node.clone();
        let app = Router::new()
            .route("/api/application/servers/{id}", get(|State(s): State<Arc<Seen>>| async move {
                s.panel.fetch_add(1, Ordering::SeqCst);
                Json(json!({ "object": "server", "attributes": {
                    "id": 41, "uuid": SERVER, "identifier": "1a2b3c4d", "name": "Cloud", "user": 1, "node": 7, "egg": 3,
                    "limits": { "memory": 1024, "disk": 15360, "cpu": 100 }, "feature_limits": { "backups": 3 }
                } }))
            }))
            .route("/api/application/nodes", get(move || async move {
                Json(json!({ "object": "list", "data": [{ "object": "node", "attributes": one }] }))
            }))
            .route("/api/application/nodes/7", get(move || async move { Json(json!({ "object": "node", "attributes": node })) }))
            .route("/api/application/nodes/7/configuration", get(move || async move { Json(json!({ "token": token })) }))
            .route("/api/servers", get(|| async { Json(json!([wings_server("running")])) }))
            .route("/api/servers/{uuid}", get(|State(s): State<Arc<Seen>>, headers: HeaderMap| async move {
                s.node.fetch_add(1, Ordering::SeqCst);
                if headers["authorization"] != "Bearer node-token" {
                    return Code::FORBIDDEN.into_response();
                }
                Json(wings_server("running")).into_response()
            }))
            .route("/api/client/servers/{server}/backups", get(|| async {
                Json(json!({ "data": [
                    { "object": "backup", "attributes": { "uuid": "aaaaaaaa-0000-4000-8000-000000000001", "name": "Older", "bytes": 10, "is_successful": true, "created_at": "2026-12-01T10:00:00+00:00", "completed_at": "2026-12-01T10:01:00+00:00" } },
                    { "object": "backup", "attributes": { "uuid": "aaaaaaaa-0000-4000-8000-000000000002", "name": "Newer", "bytes": 0, "is_successful": false, "created_at": "2026-12-02T10:00:00+00:00", "completed_at": null } }
                ], "meta": { "backup_count": 2, "pagination": { "total_pages": 1 } } }))
            }).post(|Path(server): Path<String>| async move {
                match server.as_str() {
                    "full0000" => (Code::BAD_REQUEST, Json(json!({ "errors": [{ "code": "TooManyBackupsException", "status": "400", "detail": "limit of 3" }] }))).into_response(),
                    "fast0000" => (Code::TOO_MANY_REQUESTS, [("retry-after", "240")], Json(json!({ "errors": [] }))).into_response(),
                    "busy0000" => (Code::CONFLICT, Json(json!({ "errors": [] }))).into_response(),
                    "deny0000" => (Code::FORBIDDEN, Json(json!({ "errors": [] }))).into_response(),
                    _ => Json(json!({ "object": "backup", "attributes": { "uuid": "aaaaaaaa-0000-4000-8000-000000000003", "name": "Mine", "bytes": 0, "is_successful": false, "created_at": "2026-12-03T10:00:00+00:00", "completed_at": null } })).into_response(),
                }
            }))
            .route("/api/client/servers/{server}/schedules", get(|State(s): State<Arc<Seen>>| async move {
                let all = s.schedules.lock().unwrap().iter().map(|a| json!({ "object": "server_schedule", "attributes": a })).collect::<Vec<_>>();
                Json(json!({ "object": "list", "data": all }))
            }).post(|State(s): State<Arc<Seen>>, Json(b): Json<Value>| async move {
                let mut all = s.schedules.lock().unwrap();
                let made = json!({
                    "id": all.len() + 1, "name": b["name"], "is_active": b["is_active"], "cron": { "hour": b["hour"], "minute": b["minute"] },
                    "next_run_at": "2026-12-27T02:15:00+01:00", "relationships": { "tasks": { "object": "list", "data": [] } }
                });
                all.push(made.clone());
                Json(json!({ "object": "server_schedule", "attributes": made }))
            }))
            .route("/api/client/servers/{server}/schedules/{id}", delete(|State(s): State<Arc<Seen>>, Path((_, id)): Path<(String, u64)>| async move {
                s.schedules.lock().unwrap().retain(|x| x["id"] != id);
                Code::NO_CONTENT
            }))
            .route("/api/client/servers/{server}/schedules/{id}/tasks", post(|State(s): State<Arc<Seen>>, Path((server, id)): Path<(String, u64)>, Json(b): Json<Value>| async move {
                if server == "notask00" {
                    return Code::UNPROCESSABLE_ENTITY;
                }
                for x in s.schedules.lock().unwrap().iter_mut().filter(|x| x["id"] == id) {
                    x["relationships"]["tasks"]["data"].as_array_mut().unwrap().push(json!({ "attributes": b }));
                }
                Code::OK
            }))
            .route("/api/client/servers/{server}/backups/{backup}", delete(|| async { Code::NO_CONTENT }))
            .route("/api/client/servers/{server}/backups/{backup}/restore", post(|Json(b): Json<Value>| async move {
                if b == json!({ "truncate": true }) { Code::NO_CONTENT } else { Code::UNPROCESSABLE_ENTITY }
            }))
            .route("/api/client/servers/{server}/backups/{backup}/download", get(|| async {
                Json(json!({ "object": "signed_url", "attributes": { "url": "https://node.example/download/backup?token=abc" } }))
            }))
            .with_state(seen.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let engine = OcdEngine::with_pelican(
            "FSN1".into(), "vaultscope.dev".into(), format!("http://127.0.0.1:{port}"),
            Some("app-key".into()), Some("client-key".into()), 1, None,
        );
        (engine, seen)
    }

    #[test]
    fn an_offline_server_uses_only_disk() {
        let u = parse_usage(&wings_server("offline"));
        assert_eq!((u.cpu_percent, u.memory_bytes, u.network_rx_bytes, u.uptime_seconds), (0.0, 0, 0, 0));
        assert_eq!(u.disk_bytes, 2147483648);
        assert_eq!(parse_usage(&json!({})).state, "offline");
    }

    #[tokio::test]
    async fn usage_comes_from_the_node_and_the_panel_is_asked_once() {
        let (engine, seen) = panel("node-token").await;
        for _ in 0..3 {
            let (usage, link) = engine.server_usage(41).await.unwrap();
            assert_eq!(usage.state, "running");
            assert_eq!(usage.cpu_percent, 37.5);
            assert_eq!(usage.memory_bytes, 536870912);
            assert_eq!(usage.uptime_seconds, 93);
            assert_eq!((usage.network_rx_bytes, usage.network_tx_bytes), (1200, 3400));
            assert_eq!(link.memory_limit_bytes, 1073741824);
            assert_eq!((link.cpu_limit_percent, link.backup_limit), (100, 3));
        }
        assert_eq!(seen.panel.load(Ordering::SeqCst), 1);
        assert_eq!(seen.node.load(Ordering::SeqCst), 3);
        let (all, _) = engine.usage_of_all_servers().await.unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].0, SERVER);
    }

    #[tokio::test]
    async fn a_refused_node_token_is_fetched_again_once() {
        let (engine, seen) = panel("old-token").await;
        assert!(matches!(engine.server_usage(41).await, Err(ConnectorError::AuthFailed)));
        assert_eq!(seen.node.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn backups_are_listed_made_restored_and_deleted() {
        let (engine, _) = panel("node-token").await;
        let id = Uuid::parse_str("aaaaaaaa-0000-4000-8000-000000000001").unwrap();
        let list = engine.list_backups("1a2b3c4d").await.unwrap();
        assert_eq!(list.iter().map(|b| b.name.as_str()).collect::<Vec<_>>(), ["Newer", "Older"]);
        assert!(list[0].completed_at.is_none());
        assert_eq!(engine.create_backup("1a2b3c4d", Some("Mine")).await.unwrap().name, "Mine");
        engine.restore_backup("1a2b3c4d", id, true).await.unwrap();
        engine.delete_backup("1a2b3c4d", id).await.unwrap();
        assert!(engine.backup_download_url("1a2b3c4d", id).await.unwrap().starts_with("https://node.example/"));
    }

    #[tokio::test]
    async fn the_daily_backup_is_a_schedule_of_its_own() {
        let (engine, seen) = panel("node-token").await;
        let own = json!({ "id": 90, "name": "Restart at night", "is_active": true, "relationships": { "tasks": { "data": [] } } });
        seen.schedules.lock().unwrap().push(own);
        assert_eq!(engine.daily_backup("1a2b3c4d").await.unwrap(), None);

        // Switching it on twice leaves one schedule, at the later time.
        engine.set_daily_backup("1a2b3c4d", Some(125)).await.unwrap();
        engine.set_daily_backup("1a2b3c4d", Some(195)).await.unwrap();
        let daily = engine.daily_backup("1a2b3c4d").await.unwrap().unwrap();
        assert!(daily.active && daily.next_at.is_some());
        {
            let all = seen.schedules.lock().unwrap();
            assert_eq!(all.len(), 2);
            assert_eq!((all[1]["cron"]["hour"].as_str(), all[1]["cron"]["minute"].as_str()), (Some("3"), Some("15")));
            assert_eq!(all[1]["relationships"]["tasks"]["data"][0]["attributes"]["action"], "backup");
        }

        // Off: the customer's own schedule stays.
        engine.set_daily_backup("1a2b3c4d", None).await.unwrap();
        assert_eq!(engine.daily_backup("1a2b3c4d").await.unwrap(), None);
        assert_eq!(seen.schedules.lock().unwrap().len(), 1);

        // Without its task it would never make a backup, so nothing is left of it.
        assert!(engine.set_daily_backup("notask00", Some(125)).await.is_err());
        assert_eq!(seen.schedules.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn the_panels_refusals_are_told_apart() {
        let (engine, _) = panel("node-token").await;
        assert!(matches!(engine.create_backup("full0000", None).await, Err(PanelError::LimitReached)));
        assert!(matches!(engine.create_backup("fast0000", None).await, Err(PanelError::TooSoon { retry_after_seconds: Some(240) })));
        assert!(matches!(engine.create_backup("busy0000", None).await, Err(PanelError::Busy)));
        assert!(matches!(engine.create_backup("deny0000", None).await, Err(PanelError::Refused)));
        assert!(matches!(engine.create_backup("../users", None).await, Err(PanelError::NotFound)));
        let without_key = OcdEngine::with_pelican("FSN1".into(), "vaultscope.dev".into(), "http://127.0.0.1:9".into(), Some("k".into()), None, 1, None);
        assert!(!without_key.can_manage_backups());
        assert!(matches!(without_key.list_backups("1a2b3c4d").await, Err(PanelError::NotConfigured)));
    }
}
