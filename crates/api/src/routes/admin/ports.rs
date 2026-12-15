//! Admin "Ports": the Pelican allocation ranges (port pools) that OCD apps and game servers
//! draw from, and the ports each service holds.
//!
//! Reading needs `services.view`; creating pools and adding or removing a service's ports needs
//! `services.manage`. Pelican stays the source of truth for whether a port is assigned;
//! `service_ports` records which service and role each port belongs to.

use axum::extract::{Path, Query, State};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{FromRow, PgPool};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;
use vaultscope_connectors::ocd_engine::PortPool;

use crate::auth::AuthAdmin;
use crate::error::ApiError;
use crate::state::AppState;

/// Ports a pool may never contain: panel, Wings and SFTP on the node.
const RESERVED_PORTS: &[i32] = &[22, 80, 443, 2022, 2222, 8080];
/// Pelican creates a range in one request; larger ranges are split by the admin.
const MAX_POOL_SIZE: i32 = 1000;
const ROLES: &[&str] = &["game", "query", "rcon", "tv", "app", "reliable", "txadmin", "web", "voice", "extra"];

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_pools, create_pool))
        .routes(routes!(delete_pool))
        .routes(routes!(list_allocations))
        .routes(routes!(list_service_ports, add_service_port))
        .routes(routes!(remove_service_port))
        .routes(routes!(sync_service_ports))
}

#[derive(Debug, Serialize, Deserialize, FromRow, ToSchema, Clone)]
pub struct PoolRow {
    pub id: Uuid,
    pub node_id: i64,
    pub ip: String,
    pub port_start: i32,
    pub port_end: i32,
    pub purpose: String,
    pub label: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PoolView {
    #[serde(flatten)]
    pub pool: PoolRow,
    /// Allocations Pelican has inside the range.
    pub allocations: i64,
    pub assigned: i64,
    pub free: i64,
}

#[derive(Debug, Serialize, Deserialize, FromRow, ToSchema, Clone)]
pub struct ServicePortRow {
    pub id: Uuid,
    pub service_id: Uuid,
    pub pelican_allocation_id: i64,
    pub node_id: i64,
    pub ip: String,
    pub port: i32,
    pub role: String,
    pub env_variable: Option<String>,
    pub is_primary: bool,
    pub created_at: DateTime<Utc>,
}

/// The pools for one purpose, in the shape the OCD connector expects (`extra.port_pools`).
pub(crate) async fn pools_for_purpose(db: &PgPool, purpose: &str) -> Result<Vec<PortPool>, ApiError> {
    let rows: Vec<PoolRow> = sqlx::query_as("SELECT * FROM ocd_port_pools WHERE purpose = $1 ORDER BY port_start")
        .bind(purpose)
        .fetch_all(db)
        .await?;
    Ok(rows
        .into_iter()
        .map(|r| PortPool { node_id: r.node_id, ip: r.ip, port_start: r.port_start as i64, port_end: r.port_end as i64 })
        .collect())
}

async fn live_engine(state: &AppState) -> Result<vaultscope_connectors::ocd_engine::OcdEngine, ApiError> {
    let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
    if !engine.is_live_pelican() {
        return Err(ApiError::BadRequest("The Pelican panel isn't connected (PELICAN_APP_API_KEY).".into()));
    }
    Ok(engine)
}

fn log(state: &AppState, auth: &AuthAdmin, action: &str, detail: String) {
    crate::activity::spawn_record(
        state.db.clone(),
        Some(auth.0.sub),
        vaultscope_db::models::ActorType::Staff,
        auth.0.email.clone(),
        "ports".to_string(),
        action.to_string(),
        "port".to_string(),
        detail,
    );
}

fn pelican_server_id(resource_id: &str) -> Option<i64> {
    resource_id.strip_prefix("pelican-")?.split(':').next()?.parse().ok()
}

#[utoipa::path(get, path = "/pools", tag = "Admin Ports", security(("bearer_auth" = [])),
    responses((status = 200, body = [PoolView])))]
pub(crate) async fn list_pools(auth: AuthAdmin, State(state): State<AppState>) -> Result<Json<Vec<PoolView>>, ApiError> {
    crate::require_permission!(auth, state, "services.view");
    let pools: Vec<PoolRow> = sqlx::query_as("SELECT * FROM ocd_port_pools ORDER BY node_id, port_start")
        .fetch_all(&state.db)
        .await?;
    let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
    let mut by_node: std::collections::HashMap<i64, Vec<vaultscope_connectors::ocd_engine::PelicanAllocationAttributes>> =
        std::collections::HashMap::new();
    if engine.is_live_pelican() {
        for node in pools.iter().map(|p| p.node_id).collect::<std::collections::BTreeSet<_>>() {
            if let Ok(list) = engine.list_node_allocations(node).await {
                by_node.insert(node, list);
            }
        }
    }
    Ok(Json(
        pools
            .into_iter()
            .map(|p| {
                let inside: Vec<_> = by_node
                    .get(&p.node_id)
                    .map(|l| {
                        l.iter()
                            .filter(|a| a.ip == p.ip && (p.port_start as i64..=p.port_end as i64).contains(&a.port))
                            .collect()
                    })
                    .unwrap_or_default();
                let assigned = inside.iter().filter(|a| a.assigned).count() as i64;
                PoolView { allocations: inside.len() as i64, assigned, free: inside.len() as i64 - assigned, pool: p }
            })
            .collect(),
    ))
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreatePool {
    pub node_id: i64,
    pub ip: String,
    pub port_start: i32,
    pub port_end: i32,
    /// `apps` or `games`.
    pub purpose: String,
    #[serde(default)]
    pub label: String,
}

pub(crate) fn validate_pool(p: &CreatePool, existing: &[PoolRow]) -> Result<(), ApiError> {
    if !matches!(p.purpose.as_str(), "apps" | "games") {
        return Err(ApiError::BadRequest("Purpose must be apps or games.".into()));
    }
    if p.ip.parse::<std::net::IpAddr>().is_err() {
        return Err(ApiError::BadRequest("Enter the node's IP address.".into()));
    }
    if !(1024..=65535).contains(&p.port_start) || !(1024..=65535).contains(&p.port_end) || p.port_end < p.port_start {
        return Err(ApiError::BadRequest("Ports must be between 1024 and 65535, start ≤ end.".into()));
    }
    if p.port_end - p.port_start + 1 > MAX_POOL_SIZE {
        return Err(ApiError::BadRequest(format!("A pool can hold at most {MAX_POOL_SIZE} ports.")));
    }
    if let Some(r) = RESERVED_PORTS.iter().find(|r| (p.port_start..=p.port_end).contains(r)) {
        return Err(ApiError::BadRequest(format!("Port {r} is used by the node itself and can't be in a pool.")));
    }
    if let Some(o) = existing
        .iter()
        .find(|e| e.node_id == p.node_id && e.ip == p.ip && p.port_start <= e.port_end && e.port_start <= p.port_end)
    {
        return Err(ApiError::BadRequest(format!(
            "The range overlaps the pool {}–{} ({}).",
            o.port_start, o.port_end, o.label
        )));
    }
    Ok(())
}

#[utoipa::path(post, path = "/pools", tag = "Admin Ports", security(("bearer_auth" = [])),
    request_body = CreatePool, responses((status = 200, body = PoolRow)))]
pub(crate) async fn create_pool(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Json(body): Json<CreatePool>,
) -> Result<Json<PoolRow>, ApiError> {
    crate::require_permission!(auth, state, "services.manage");
    let existing: Vec<PoolRow> = sqlx::query_as("SELECT * FROM ocd_port_pools").fetch_all(&state.db).await?;
    validate_pool(&body, &existing)?;
    let engine = live_engine(&state).await?;
    // Pelican skips ports that already exist on the node, so re-running a range is safe.
    engine
        .create_node_allocations(body.node_id, &body.ip, None, &[format!("{}-{}", body.port_start, body.port_end)])
        .await
        .map_err(|e| ApiError::BadRequest(format!("Pelican refused the ports: {e}")))?;
    let row: PoolRow = sqlx::query_as(
        "INSERT INTO ocd_port_pools (node_id, ip, port_start, port_end, purpose, label)
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING *",
    )
    .bind(body.node_id)
    .bind(&body.ip)
    .bind(body.port_start)
    .bind(body.port_end)
    .bind(&body.purpose)
    .bind(body.label.trim())
    .fetch_one(&state.db)
    .await?;
    log(&state, &auth, "port_pool.created", format!(
        "{}:{}-{} ({})", row.ip, row.port_start, row.port_end, row.purpose
    ));
    Ok(Json(row))
}

#[derive(Debug, Deserialize, IntoParams)]
pub struct DeletePoolQuery {
    /// Also delete the pool's unassigned allocations in Pelican (runs in the background).
    #[serde(default)]
    pub remove_allocations: bool,
}

#[utoipa::path(delete, path = "/pools/{id}", tag = "Admin Ports", security(("bearer_auth" = [])),
    params(("id" = Uuid, Path), DeletePoolQuery), responses((status = 200, body = Value)))]
pub(crate) async fn delete_pool(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(q): Query<DeletePoolQuery>,
) -> Result<Json<Value>, ApiError> {
    crate::require_permission!(auth, state, "services.manage");
    let pool: PoolRow = sqlx::query_as("SELECT * FROM ocd_port_pools WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("Not found".into()))?;
    let in_use: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM service_ports WHERE node_id = $1 AND ip = $2 AND port BETWEEN $3 AND $4",
    )
    .bind(pool.node_id)
    .bind(&pool.ip)
    .bind(pool.port_start)
    .bind(pool.port_end)
    .fetch_one(&state.db)
    .await?;
    if in_use > 0 {
        return Err(ApiError::BadRequest(format!(
            "{in_use} port(s) in this pool belong to services. Move or remove them first."
        )));
    }
    sqlx::query("DELETE FROM ocd_port_pools WHERE id = $1").bind(id).execute(&state.db).await?;
    log(&state, &auth, "port_pool.deleted", format!(
        "{}:{}-{} ({})", pool.ip, pool.port_start, pool.port_end, pool.purpose
    ));
    if q.remove_allocations {
        let engine = live_engine(&state).await?;
        tokio::spawn(async move {
            let Ok(list) = engine.list_node_allocations(pool.node_id).await else { return };
            for a in list.into_iter().filter(|a| {
                !a.assigned && a.ip == pool.ip && (pool.port_start as i64..=pool.port_end as i64).contains(&a.port)
            }) {
                // Pelican rate-limits the application API; deleting hundreds of ports at once
                // would get the panel to refuse VaultScope's other requests for a minute.
                let _ = engine.delete_node_allocation(pool.node_id, a.id).await;
                tokio::time::sleep(std::time::Duration::from_millis(400)).await;
            }
        });
    }
    Ok(Json(json!({ "ok": true, "removing_allocations": q.remove_allocations })))
}

#[derive(Debug, Deserialize, IntoParams)]
pub struct AllocationQuery {
    pub pool_id: Uuid,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AllocationView {
    pub allocation_id: i64,
    pub ip: String,
    pub port: i64,
    pub assigned: bool,
    pub service_id: Option<Uuid>,
    pub service_name: Option<String>,
    pub customer_id: Option<Uuid>,
    pub customer_name: Option<String>,
    pub role: Option<String>,
    pub env_variable: Option<String>,
    pub is_primary: bool,
    /// Assigned in Pelican but not recorded for any service (a server made outside VaultScope,
    /// or one from before port tracking: "Sync from panel" fixes the latter).
    pub untracked: bool,
}

#[derive(FromRow)]
struct PortOwner {
    pelican_allocation_id: i64,
    service_id: Uuid,
    service_name: String,
    customer_id: Uuid,
    customer_name: Option<String>,
    role: String,
    env_variable: Option<String>,
    is_primary: bool,
}

#[utoipa::path(get, path = "/allocations", tag = "Admin Ports", security(("bearer_auth" = [])),
    params(AllocationQuery), responses((status = 200, body = [AllocationView])))]
pub(crate) async fn list_allocations(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Query(q): Query<AllocationQuery>,
) -> Result<Json<Vec<AllocationView>>, ApiError> {
    crate::require_permission!(auth, state, "services.view");
    let pool: PoolRow = sqlx::query_as("SELECT * FROM ocd_port_pools WHERE id = $1")
        .bind(q.pool_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("Not found".into()))?;
    let engine = live_engine(&state).await?;
    let allocs = engine
        .list_node_allocations(pool.node_id)
        .await
        .map_err(|e| {
            tracing::warn!(node_id = pool.node_id, error = %e, "Pelican list_node_allocations failed");
            ApiError::Connector(e)
        })?;
    let owners: Vec<PortOwner> = sqlx::query_as(
        "SELECT sp.pelican_allocation_id, sp.service_id, s.name AS service_name, s.customer_id,
                NULLIF(TRIM(COALESCE(c.first_name, '') || ' ' || COALESCE(c.last_name, '')), '') AS customer_name,
                sp.role, sp.env_variable, sp.is_primary
         FROM service_ports sp
         JOIN services s ON s.id = sp.service_id
         JOIN customers c ON c.id = s.customer_id
         WHERE sp.node_id = $1 AND sp.ip = $2 AND sp.port BETWEEN $3 AND $4",
    )
    .bind(pool.node_id)
    .bind(&pool.ip)
    .bind(pool.port_start)
    .bind(pool.port_end)
    .fetch_all(&state.db)
    .await?;
    let by_id: std::collections::HashMap<i64, &PortOwner> = owners.iter().map(|o| (o.pelican_allocation_id, o)).collect();
    let mut out: Vec<AllocationView> = allocs
        .into_iter()
        .filter(|a| a.ip == pool.ip && (pool.port_start as i64..=pool.port_end as i64).contains(&a.port))
        .map(|a| {
            let o = by_id.get(&a.id);
            AllocationView {
                allocation_id: a.id,
                ip: a.ip.clone(),
                port: a.port,
                assigned: a.assigned,
                service_id: o.map(|o| o.service_id),
                service_name: o.map(|o| o.service_name.clone()),
                customer_id: o.map(|o| o.customer_id),
                customer_name: o.and_then(|o| o.customer_name.clone()),
                role: o.map(|o| o.role.clone()),
                env_variable: o.and_then(|o| o.env_variable.clone()),
                is_primary: o.map(|o| o.is_primary).unwrap_or(false),
                untracked: a.assigned && o.is_none(),
            }
        })
        .collect();
    out.sort_by_key(|a| a.port);
    Ok(Json(out))
}

async fn load_service(state: &AppState, id: Uuid) -> Result<(String, String, String), ApiError> {
    let row: Option<(String, String, String)> = sqlx::query_as(
        "SELECT s.provider_resource_id, p.category, p.provider FROM services s JOIN products p ON p.id = s.product_id WHERE s.id = $1",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?;
    row.ok_or_else(|| ApiError::NotFound("Service not found".into()))
}

#[utoipa::path(get, path = "/services/{id}", tag = "Admin Ports", security(("bearer_auth" = [])),
    params(("id" = Uuid, Path)), responses((status = 200, body = [ServicePortRow])))]
pub(crate) async fn list_service_ports(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<ServicePortRow>>, ApiError> {
    crate::require_permission!(auth, state, "services.view");
    let rows = sqlx::query_as("SELECT * FROM service_ports WHERE service_id = $1 ORDER BY is_primary DESC, port")
        .bind(id)
        .fetch_all(&state.db)
        .await?;
    Ok(Json(rows))
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct AddPort {
    /// What the port is for (`extra`, `voice`, `rcon`, ...). Default `extra`.
    #[serde(default)]
    pub role: Option<String>,
    /// A specific free allocation; otherwise the lowest free port in the service's pool.
    #[serde(default)]
    pub allocation_id: Option<i64>,
}

#[utoipa::path(post, path = "/services/{id}", tag = "Admin Ports", security(("bearer_auth" = [])),
    params(("id" = Uuid, Path)), request_body = AddPort, responses((status = 200, body = ServicePortRow)))]
pub(crate) async fn add_service_port(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(body): Json<AddPort>,
) -> Result<Json<ServicePortRow>, ApiError> {
    crate::require_permission!(auth, state, "services.manage");
    let role = body.role.as_deref().map(str::trim).filter(|r| !r.is_empty()).unwrap_or("extra");
    if !ROLES.contains(&role) {
        return Err(ApiError::BadRequest(format!("Unknown port role '{role}'.")));
    }
    let (resource_id, category, provider) = load_service(&state, id).await?;
    if provider != "ocd_engine" {
        return Err(ApiError::BadRequest("Only OCD apps and game servers have managed ports.".into()));
    }
    let server_id = pelican_server_id(&resource_id)
        .ok_or_else(|| ApiError::BadRequest("This service has no Pelican server yet.".into()))?;
    let engine = live_engine(&state).await?;
    let server = engine.get_server(server_id).await.map_err(|e| {
        tracing::warn!(server_id, error = %e, "Pelican get_server failed");
        ApiError::Connector(e)
    })?;
    let purpose = if category.eq_ignore_ascii_case("gameserver") { "games" } else { "apps" };
    let pools = pools_for_purpose(&state.db, purpose).await?;
    let alloc = match body.allocation_id {
        Some(aid) => {
            let all = engine.list_node_allocations(server.node).await.map_err(|e| {
                tracing::warn!(node_id = server.node, error = %e, "Pelican list_node_allocations failed");
                ApiError::Connector(e)
            })?;
            let a = all.into_iter().find(|a| a.id == aid).ok_or_else(|| ApiError::NotFound("Not found".into()))?;
            if a.assigned {
                return Err(ApiError::BadRequest(format!("Port {} is already in use.", a.port)));
            }
            if !pools.iter().any(|p| p.node_id == server.node && p.contains(&a.ip, a.port)) {
                return Err(ApiError::BadRequest(format!("Port {} isn't in a {purpose} pool.", a.port)));
            }
            a
        }
        None => engine
            .find_free_allocations_in_pools(server.node, &pools, 1)
            .await
            .map_err(|e| {
                tracing::warn!(node_id = server.node, error = %e, "Pelican find_free_allocations_in_pools failed");
                ApiError::Connector(e)
            })?
            .into_iter()
            .next()
            .ok_or_else(|| ApiError::BadRequest(format!("No free port left in the {purpose} pools. Add a pool first.")))?,
    };
    engine
        .change_server_allocations(server_id, &[alloc.id], &[])
        .await
        .map_err(|e| {
            tracing::warn!(server_id, alloc_id = alloc.id, error = %e, "Pelican change_server_allocations add failed");
            ApiError::Connector(e)
        })?;
    let row: ServicePortRow = sqlx::query_as(
        "INSERT INTO service_ports (service_id, pelican_allocation_id, node_id, ip, port, role, is_primary)
         VALUES ($1, $2, $3, $4, $5, $6, false) RETURNING *",
    )
    .bind(id)
    .bind(alloc.id)
    .bind(server.node)
    .bind(&alloc.ip)
    .bind(alloc.port as i32)
    .bind(role)
    .fetch_one(&state.db)
    .await?;
    log(&state, &auth, "service_port.added", format!(
        "{}:{} ({role}) → service {id}", alloc.ip, alloc.port
    ));
    Ok(Json(row))
}

#[utoipa::path(delete, path = "/services/{id}/{allocation_id}", tag = "Admin Ports", security(("bearer_auth" = [])),
    params(("id" = Uuid, Path), ("allocation_id" = i64, Path)), responses((status = 200, body = Value)))]
pub(crate) async fn remove_service_port(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path((id, allocation_id)): Path<(Uuid, i64)>,
) -> Result<Json<Value>, ApiError> {
    crate::require_permission!(auth, state, "services.manage");
    let row: ServicePortRow = sqlx::query_as("SELECT * FROM service_ports WHERE service_id = $1 AND pelican_allocation_id = $2")
        .bind(id)
        .bind(allocation_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("Not found".into()))?;
    if row.is_primary {
        return Err(ApiError::BadRequest("The main port can't be removed; it is the server's address.".into()));
    }
    if row.env_variable.is_some() {
        return Err(ApiError::BadRequest(format!(
            "The game uses this port as {}. Removing it would break the server.",
            row.env_variable.clone().unwrap_or_default()
        )));
    }
    let (resource_id, _, _) = load_service(&state, id).await?;
    let server_id = pelican_server_id(&resource_id)
        .ok_or_else(|| ApiError::BadRequest("This service has no Pelican server.".into()))?;
    let engine = live_engine(&state).await?;
    engine
        .change_server_allocations(server_id, &[], &[allocation_id])
        .await
        .map_err(|e| {
            tracing::warn!(server_id, allocation_id, error = %e, "Pelican change_server_allocations remove failed");
            ApiError::Connector(e)
        })?;
    sqlx::query("DELETE FROM service_ports WHERE id = $1").bind(row.id).execute(&state.db).await?;
    log(&state, &auth, "service_port.removed", format!(
        "{}:{} ← service {id}", row.ip, row.port
    ));
    Ok(Json(json!({ "ok": true })))
}

#[utoipa::path(post, path = "/sync", tag = "Admin Ports", security(("bearer_auth" = [])),
    responses((status = 200, body = Value)))]
/// Records the ports of OCD services that were created before port tracking (or changed in
/// the panel directly). Ports already recorded keep their role.
pub(crate) async fn sync_service_ports(auth: AuthAdmin, State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    crate::require_permission!(auth, state, "services.manage");
    let engine = live_engine(&state).await?;
    let services: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT s.id, s.provider_resource_id FROM services s JOIN products p ON p.id = s.product_id
         WHERE p.provider = 'ocd_engine' AND s.provider_resource_id LIKE 'pelican-%' AND s.status::text <> 'terminated'",
    )
    .fetch_all(&state.db)
    .await?;
    let mut recorded = 0usize;
    let mut failed = 0usize;
    for (sid, rid) in services {
        let Some(server_id) = pelican_server_id(&rid) else { continue };
        let raw = match engine
            .app_request_json::<Value>(reqwest::Method::GET, &format!("/servers/{server_id}?include=allocations"), None)
            .await
        {
            Ok(v) => v,
            Err(_) => {
                failed += 1;
                continue;
            }
        };
        let attrs = raw.get("attributes").cloned().unwrap_or_default();
        let node = attrs.get("node").and_then(Value::as_i64).unwrap_or(0);
        let primary = attrs.get("allocation").and_then(Value::as_i64);
        for a in attrs.pointer("/relationships/allocations/data").and_then(Value::as_array).cloned().unwrap_or_default() {
            let a = a.get("attributes").cloned().unwrap_or_default();
            let (Some(aid), Some(ip), Some(port)) =
                (a.get("id").and_then(Value::as_i64), a.get("ip").and_then(Value::as_str), a.get("port").and_then(Value::as_i64))
            else {
                continue;
            };
            let res = sqlx::query(
                "INSERT INTO service_ports (service_id, pelican_allocation_id, node_id, ip, port, role, is_primary)
                 VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (pelican_allocation_id) DO NOTHING",
            )
            .bind(sid)
            .bind(aid)
            .bind(node)
            .bind(ip)
            .bind(port as i32)
            .bind(if Some(aid) == primary { "web" } else { "extra" })
            .bind(Some(aid) == primary)
            .execute(&state.db)
            .await?;
            recorded += res.rows_affected() as usize;
        }
        // The panel's rate limit: one server per 250 ms keeps a sync well under it.
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    log(&state, &auth, "service_port.synced", format!("{recorded} recorded"));
    Ok(Json(json!({ "recorded": recorded, "failed": failed })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool(start: i32, end: i32) -> PoolRow {
        PoolRow {
            id: Uuid::nil(),
            node_id: 1,
            ip: "176.9.0.167".into(),
            port_start: start,
            port_end: end,
            purpose: "apps".into(),
            label: "apps".into(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    fn req(start: i32, end: i32, purpose: &str) -> CreatePool {
        CreatePool { node_id: 1, ip: "176.9.0.167".into(), port_start: start, port_end: end, purpose: purpose.into(), label: String::new() }
    }

    #[test]
    fn rejects_overlap_reserved_and_bad_input() {
        let existing = vec![pool(3000, 3499)];
        assert!(validate_pool(&req(3400, 3600, "games"), &existing).is_err());
        assert!(validate_pool(&req(8000, 8100, "games"), &existing).is_err(), "8080 is Wings");
        assert!(validate_pool(&req(6000, 7500, "games"), &existing).is_err(), "too large");
        assert!(validate_pool(&req(6000, 6199, "mail"), &existing).is_err());
        assert!(validate_pool(&req(500, 600, "games"), &existing).is_err());
        let mut bad_ip = req(6000, 6199, "games");
        bad_ip.ip = "node.example".into();
        assert!(validate_pool(&bad_ip, &existing).is_err());
        assert!(validate_pool(&req(6000, 6199, "games"), &existing).is_ok());
        assert!(validate_pool(&req(3500, 3999, "apps"), &existing).is_ok(), "adjacent is fine");
    }

    #[test]
    fn parses_pelican_resource_ids() {
        assert_eq!(pelican_server_id("pelican-464:a1732089"), Some(464));
        assert_eq!(pelican_server_id("hetzner-12"), None);
        assert_eq!(pelican_server_id("pelican-x:y"), None);
    }
}
