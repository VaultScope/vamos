//! What OCD apps and game servers use: live figures from the node, and the last day or week from
//! the samples that `run_sampler` writes every five minutes.

use std::collections::HashMap;
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::Json;
use chrono::{DateTime, TimeZone, Timelike, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;
use vaultscope_connectors::ocd_engine::OcdEngine;
use vaultscope_connectors::ocd_live::ServerUsage;
use vaultscope_db::models::Service;

use super::ocd::require_running_ocd_service;
use crate::auth::AuthCustomer;
use crate::error::ApiError;
use crate::state::AppState;

const SAMPLE_EVERY_SECS: i64 = 300;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_glances))
        .routes(routes!(get_instance_stats))
        .routes(routes!(get_instance_usage))
}

/// The panel's id of a service that runs on our nodes. `None` for apps on a server of the
/// customer: nobody measures or backs those up from here.
pub(crate) fn managed_server_id(engine: &OcdEngine, srv: &Service) -> Option<i64> {
    engine.is_live_pelican().then(|| engine.parse_pelican_server_id(&srv.provider_resource_id)).flatten()
}

/// What a list of services shows of an app or game server.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct Glance {
    service_id: Uuid,
    /// Whether it ran when it was last measured, which is every five minutes. `null` = not measured lately.
    running: Option<bool>,
    /// When that was.
    measured_at: Option<DateTime<Utc>>,
    /// Average use of each of the last 24 hours, oldest first. 100 = one full core, `null` = not measured.
    cpu_percent: Vec<Option<f32>>,
    /// What the plan allows, in the same unit. `null` = the plan doesn't say.
    cpu_limit_percent: Option<i64>,
    /// When it was last measured. `null` = not measured lately.
    memory_bytes: Option<i64>,
    memory_limit_bytes: Option<i64>,
    /// Received and sent in the last 24 hours.
    traffic_bytes: i64,
    /// The main port. Players connect to it.
    port: Option<i32>,
    /// DNS service of the game (`_minecraft._tcp`): its address works without the port.
    srv: Option<String>,
}

/// CPU use of the last 24 hours and the main port of every app and game server, and whether each VPS runs.
#[utoipa::path(
    get,
    path = "/glances",
    tag = "Storefront OCD",
    security(("bearer_auth" = [])),
    responses((status = 200, description = "One entry per app, game server and VPS", body = [Glance]))
)]
pub(crate) async fn list_glances(
    auth: AuthCustomer,
    State(state): State<AppState>,
    api_key: Option<axum::Extension<crate::auth::AuthenticatedApiKey>>,
) -> Result<Json<Vec<Glance>>, ApiError> {
    type Row = (Uuid, Option<i32>, Option<String>, Option<String>, Option<String>);
    let services: Vec<Row> = sqlx::query_as(
        "SELECT s.id,
                (SELECT p.port FROM service_ports p WHERE p.service_id = s.id AND p.is_primary LIMIT 1),
                t.compose_template #>> '{game,srv}',
                plan.specs ->> 'cpu_cores',
                plan.specs ->> 'ram_mb'
         FROM services s
         LEFT JOIN ocd_app_templates t ON t.slug = s.ocd_template_slug
         LEFT JOIN products plan ON plan.id = s.product_id
         WHERE s.customer_id = $1 AND s.ocd_template_slug IS NOT NULL AND s.status <> 'terminated'::service_status",
    )
    .bind(auth.0.sub)
    .fetch_all(&state.db)
    .await?;
    let ids: Vec<Uuid> = services.iter().map(|s| s.0).collect();
    let hours: Vec<(Uuid, i32, f32)> = sqlx::query_as(
        "SELECT service_id, floor(extract(epoch FROM now() - sampled_at) / 3600)::int AS ago, avg(cpu_percent)::real
         FROM ocd_usage_samples
         WHERE service_id = ANY($1) AND sampled_at > now() - interval '24 hours'
         GROUP BY 1, 2",
    )
    .bind(&ids)
    .fetch_all(&state.db)
    .await?;
    // The node counts no memory for a server that is stopped.
    let latest: HashMap<Uuid, (i64, DateTime<Utc>)> = sqlx::query_as::<_, (Uuid, i64, DateTime<Utc>)>(
        "SELECT DISTINCT ON (service_id) service_id, memory_bytes, sampled_at
         FROM ocd_usage_samples
         WHERE service_id = ANY($1) AND sampled_at > now() - interval '15 minutes'
         ORDER BY service_id, sampled_at DESC",
    )
    .bind(&ids)
    .fetch_all(&state.db)
    .await?
    .into_iter()
    .map(|(id, memory, at)| (id, (memory, at)))
    .collect();
    // The counters start at zero again when a server restarts, as in `points`.
    let traffic: HashMap<Uuid, i64> = sqlx::query_as::<_, (Uuid, i64)>(
        "SELECT service_id, sum(CASE WHEN total >= before THEN total - before ELSE total END)::bigint
         FROM (SELECT service_id, network_rx_bytes + network_tx_bytes AS total,
                      lag(network_rx_bytes + network_tx_bytes) OVER (PARTITION BY service_id ORDER BY sampled_at) AS before
               FROM ocd_usage_samples
               WHERE service_id = ANY($1) AND sampled_at > now() - interval '24 hours') steps
         WHERE before IS NOT NULL
         GROUP BY service_id",
    )
    .bind(&ids)
    .fetch_all(&state.db)
    .await?
    .into_iter()
    .collect();
    let mut cpu: HashMap<Uuid, Vec<Option<f32>>> = HashMap::new();
    for (id, ago, percent) in hours {
        if let Some(hour) = cpu.entry(id).or_insert_with(|| vec![None; 24]).get_mut(23 - ago.clamp(0, 23) as usize) {
            *hour = Some((percent * 10.0).round() / 10.0);
        }
    }
    let mut glances: Vec<Glance> =
        services
            .into_iter()
            .map(|(service_id, port, srv, cores, ram_mb)| {
                let (memory_bytes, measured_at) = latest.get(&service_id).copied().unzip();
                let newer = crate::service_stream::seen(service_id).filter(|(_, at)| measured_at.is_none_or(|m| *at > m));
                let positive = |spec: Option<String>| spec.and_then(|n| n.trim().parse::<f64>().ok()).filter(|n| *n > 0.0);
                Glance {
                    service_id,
                    running: newer.map(|(runs, _)| runs).or(memory_bytes.map(|used| used > 0)),
                    measured_at: newer.map(|(_, at)| at).or(measured_at),
                    cpu_percent: cpu.remove(&service_id).unwrap_or_default(),
                    cpu_limit_percent: positive(cores).map(|c| (c * 100.0).round() as i64),
                    memory_bytes,
                    memory_limit_bytes: positive(ram_mb).map(|mb| (mb * 1_048_576.0) as i64),
                    traffic_bytes: traffic.get(&service_id).copied().unwrap_or(0),
                    port,
                    srv,
                }
            })
            .collect();
    glances.extend(vps_glances(&state, auth.0.sub).await?);
    glances.retain(|g| api_key.as_deref().is_none_or(|key| key.sees(g.service_id)));
    Ok(Json(glances))
}

/// Hetzner tells in one request whether each server runs. While it doesn't answer, the rest of the
/// list isn't kept waiting for that.
async fn vps_glances(state: &AppState, customer: Uuid) -> Result<Vec<Glance>, ApiError> {
    let Some(api) = crate::servers::hetzner_cloud(&state.config) else { return Ok(Vec::new()) };
    let own: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT s.id, s.provider_resource_id
         FROM services s JOIN products p ON p.id = s.product_id
         WHERE s.customer_id = $1 AND p.provider = 'hetzner_cloud' AND s.status = 'running' AND s.provider_resource_id <> ''",
    )
    .bind(customer)
    .fetch_all(&state.db)
    .await?;
    if own.is_empty() {
        return Ok(Vec::new());
    }
    let answer = tokio::time::timeout(std::time::Duration::from_secs(3), crate::servers::cloud_servers(&api)).await;
    let Ok(Ok(all)) = answer else { return Ok(Vec::new()) };
    let glance = |(service_id, number): (Uuid, String)| {
        let running = all.get(number.trim())?.status != "off";
        Some(Glance {
            service_id,
            running: Some(running),
            measured_at: Some(Utc::now()),
            cpu_percent: Vec::new(),
            cpu_limit_percent: None,
            memory_bytes: None,
            memory_limit_bytes: None,
            traffic_bytes: 0,
            port: None,
            srv: None,
        })
    };
    Ok(own.into_iter().filter_map(glance).collect())
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct LiveStats {
    /// `running`, `starting`, `stopping` or `offline`.
    state: String,
    uptime_seconds: i64,
    /// 100 = one full core.
    cpu_percent: f64,
    /// What the plan allows, in the same unit. 0 = no limit.
    cpu_limit_percent: i64,
    memory_bytes: i64,
    memory_limit_bytes: i64,
    disk_bytes: i64,
    disk_limit_bytes: i64,
    /// Counted since the server was last started.
    network_rx_bytes: i64,
    network_tx_bytes: i64,
    measured_at: DateTime<Utc>,
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct InstanceStats {
    live: Option<LiveStats>,
    /// Why there are no figures: `own_server` (it runs on a server of the customer) or
    /// `unreachable` (the node didn't answer, try again).
    unavailable: Option<&'static str>,
}

/// CPU, memory, disk and network use of an app or game server right now.
#[utoipa::path(
    get,
    path = "/instances/{id}/stats",
    tag = "Storefront OCD",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses((status = 200, description = "Live usage and the limits of the plan", body = InstanceStats))
)]
pub(crate) async fn get_instance_stats(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<InstanceStats>, ApiError> {
    let (srv, _) = require_running_ocd_service(&state.db, id, auth.0.sub).await?;
    let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
    let Some(server) = managed_server_id(&engine, &srv) else {
        return Ok(Json(InstanceStats { live: None, unavailable: Some("own_server") }));
    };
    Ok(Json(match engine.server_usage(server).await {
        Ok((now, plan)) => InstanceStats {
            live: Some(LiveStats {
                state: now.state,
                uptime_seconds: now.uptime_seconds,
                cpu_percent: now.cpu_percent,
                cpu_limit_percent: plan.cpu_limit_percent,
                memory_bytes: now.memory_bytes,
                memory_limit_bytes: plan.memory_limit_bytes,
                disk_bytes: now.disk_bytes,
                disk_limit_bytes: plan.disk_limit_bytes,
                network_rx_bytes: now.network_rx_bytes,
                network_tx_bytes: now.network_tx_bytes,
                measured_at: Utc::now(),
            }),
            unavailable: None,
        },
        Err(e) => {
            // An open page asks every few seconds, so this is no error for the error tracker.
            tracing::warn!("No live figures for {}: {}", srv.id, e);
            InstanceStats { live: None, unavailable: Some("unreachable") }
        }
    }))
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, ToSchema, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum UsageRange {
    Day,
    Week,
}

impl UsageRange {
    fn hours(self) -> i64 {
        match self {
            Self::Day => 24,
            Self::Week => 24 * 7,
        }
    }

    /// Seconds one point of the graph stands for: about 150 points in either range.
    fn step(self) -> i64 {
        match self {
            Self::Day => 600,
            Self::Week => 3600,
        }
    }
}

#[derive(Deserialize, IntoParams)]
pub(crate) struct UsageQuery {
    /// `day` (one point every 10 minutes) or `week` (one point an hour). Default: `day`.
    range: Option<UsageRange>,
}

#[derive(Debug, Clone, FromRow)]
struct Sample {
    sampled_at: DateTime<Utc>,
    cpu_percent: f32,
    memory_bytes: i64,
    disk_bytes: i64,
    network_rx_bytes: i64,
    network_tx_bytes: i64,
}

#[derive(Debug, Serialize, ToSchema, PartialEq)]
pub(crate) struct UsagePoint {
    /// Start of the time this point stands for.
    at: DateTime<Utc>,
    /// Average, 100 = one full core.
    cpu_percent: f64,
    /// Average.
    memory_bytes: i64,
    /// At the end of the time.
    disk_bytes: i64,
    /// Received and sent within the time.
    network_rx_bytes: i64,
    network_tx_bytes: i64,
    /// The seconds that took: less than a step for the one that isn't over yet, and 0 where no
    /// measurement before says what is new.
    network_seconds: i64,
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct UsageHistory {
    range: UsageRange,
    step_seconds: i64,
    points: Vec<UsagePoint>,
}

/// Averages samples (oldest first) over steps. The network counters of a container start at zero
/// again when it restarts, so a smaller counter than before counts from zero.
fn points(samples: &[Sample], step: i64) -> Vec<UsagePoint> {
    let mut out: Vec<UsagePoint> = Vec::new();
    let mut count = 0.0;
    let mut memory = 0.0;
    let mut before: Option<&Sample> = None;
    let grown = |now: i64, was: Option<i64>| match was {
        None => 0,
        Some(was) if now >= was => now - was,
        Some(_) => now,
    };
    for s in samples {
        let start = s.sampled_at.timestamp().div_euclid(step) * step;
        let at = Utc.timestamp_opt(start, 0).single().unwrap_or(s.sampled_at);
        if out.last().map(|p| p.at) != Some(at) {
            count = 0.0;
            memory = 0.0;
            out.push(UsagePoint { at, cpu_percent: 0.0, memory_bytes: 0, disk_bytes: 0, network_rx_bytes: 0, network_tx_bytes: 0, network_seconds: 0 });
        }
        let point = out.last_mut().expect("pushed above");
        count += 1.0;
        memory += s.memory_bytes as f64;
        point.cpu_percent += (f64::from(s.cpu_percent) - point.cpu_percent) / count;
        point.memory_bytes = (memory / count) as i64;
        point.disk_bytes = s.disk_bytes;
        point.network_rx_bytes += grown(s.network_rx_bytes, before.map(|b| b.network_rx_bytes));
        point.network_tx_bytes += grown(s.network_tx_bytes, before.map(|b| b.network_tx_bytes));
        point.network_seconds += before.map_or(0, |b| (s.sampled_at - b.sampled_at).num_seconds());
        before = Some(s);
    }
    for p in &mut out {
        p.cpu_percent = (p.cpu_percent * 10.0).round() / 10.0;
    }
    out
}

/// CPU, memory, disk and network use of the last day or week. Usage is kept for seven days.
#[utoipa::path(
    get,
    path = "/instances/{id}/usage",
    tag = "Storefront OCD",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Service ID"), UsageQuery),
    responses((status = 200, description = "Usage over time, oldest first", body = UsageHistory))
)]
pub(crate) async fn get_instance_usage(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(query): Query<UsageQuery>,
) -> Result<Json<UsageHistory>, ApiError> {
    let (srv, _) = require_running_ocd_service(&state.db, id, auth.0.sub).await?;
    let range = query.range.unwrap_or(UsageRange::Day);
    let samples: Vec<Sample> = sqlx::query_as(
        "SELECT sampled_at, cpu_percent, memory_bytes, disk_bytes, network_rx_bytes, network_tx_bytes
         FROM ocd_usage_samples
         WHERE service_id = $1 AND sampled_at >= $2
         ORDER BY sampled_at",
    )
    .bind(srv.id)
    .bind(Utc::now() - chrono::Duration::hours(range.hours()))
    .fetch_all(&state.db)
    .await?;
    Ok(Json(UsageHistory { range, step_seconds: range.step(), points: points(&samples, range.step()) }))
}

/// Measures every running app and game server once: one request per node.
pub async fn sample_once(state: &AppState) -> Result<usize, ApiError> {
    let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
    if !engine.is_live_pelican() {
        return Ok(0);
    }
    let services: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT s.id, s.provider_resource_id
         FROM services s JOIN products p ON p.id = s.product_id
         WHERE s.status = 'running'::service_status
           AND s.provider_resource_id <> ''
           AND (p.provider = 'ocd_engine' OR lower(p.category) IN ('odp', 'ocd'))",
    )
    .fetch_all(&state.db)
    .await?;
    if services.is_empty() {
        return Ok(0);
    }

    // The panel's short identifier is the start of the id the node uses.
    let (all, silent) = engine.usage_of_all_servers().await?;
    crate::notices::note_silent(&silent, Utc::now());
    let usage: HashMap<String, ServerUsage> = all
        .into_iter()
        .map(|(uuid, usage)| (uuid.chars().take(8).collect(), usage))
        .collect();
    let (mut ids, mut cpu, mut memory, mut disk, mut rx, mut tx) = (vec![], vec![], vec![], vec![], vec![], vec![]);
    for (id, resource) in &services {
        let Some(server) = engine.parse_pelican_server_id(resource) else { continue };
        let short: String = match engine.parse_pelican_identifier(resource) {
            Some(ident) => ident.chars().take(8).collect(),
            None => match engine.server_link(server).await {
                Ok(link) => link.uuid.chars().take(8).collect(),
                Err(_) => continue,
            },
        };
        if let Some(u) = usage.get(&short) {
            ids.push(*id);
            cpu.push(u.cpu_percent as f32);
            memory.push(u.memory_bytes);
            disk.push(u.disk_bytes);
            rx.push(u.network_rx_bytes);
            tx.push(u.network_tx_bytes);
        }
    }

    if let Err(e) = crate::alerts::watch_apps(state, &engine, &usage, Utc::now()).await {
        tracing::warn!("Apps and game servers were not checked for alerts: {:?}", e);
    }

    // On the five-minute mark, so two API processes never write the same measurement twice.
    let now = Utc::now().timestamp();
    let mark = Utc.timestamp_opt(now - now.rem_euclid(SAMPLE_EVERY_SECS), 0).single().unwrap_or_else(Utc::now);
    let written = sqlx::query(
        "INSERT INTO ocd_usage_samples
             (service_id, sampled_at, cpu_percent, memory_bytes, disk_bytes, network_rx_bytes, network_tx_bytes)
         SELECT u.id, $1, u.cpu, u.memory, u.disk, u.rx, u.tx
         FROM UNNEST($2::uuid[], $3::real[], $4::bigint[], $5::bigint[], $6::bigint[], $7::bigint[])
              AS u(id, cpu, memory, disk, rx, tx)
         JOIN services s ON s.id = u.id
         ON CONFLICT DO NOTHING",
    )
    .bind(mark)
    .bind(&ids)
    .bind(&cpu)
    .bind(&memory)
    .bind(&disk)
    .bind(&rx)
    .bind(&tx)
    .execute(&state.db)
    .await?
    .rows_affected();
    Ok(written as usize)
}

/// Measures every five minutes and deletes what is older than seven days once an hour.
pub async fn run_sampler(state: AppState, mut shutdown: tokio::sync::watch::Receiver<bool>) {
    loop {
        let now = Utc::now().timestamp();
        // A few seconds after the mark, when other timers have fired.
        let wait = SAMPLE_EVERY_SECS - now.rem_euclid(SAMPLE_EVERY_SECS) + 7;
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(wait as u64)) => {}
            _ = shutdown.changed() => return,
        }
        if let Err(e) = sample_once(&state).await {
            tracing::warn!("Usage of apps and game servers was not measured: {:?}", e);
        }
        if Utc::now().minute() < 5 {
            if let Err(e) = sqlx::query("DELETE FROM ocd_usage_samples WHERE sampled_at < now() - interval '7 days'")
                .execute(&state.db)
                .await
            {
                tracing::warn!("Old usage samples were not deleted: {}", e);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(minute: i64, cpu: f32, memory: i64, rx: i64) -> Sample {
        Sample {
            sampled_at: Utc.timestamp_opt(1_800_000_000 + minute * 60, 0).unwrap(),
            cpu_percent: cpu,
            memory_bytes: memory,
            disk_bytes: 100 + minute,
            network_rx_bytes: rx,
            network_tx_bytes: rx * 2,
        }
    }

    #[test]
    fn averages_over_each_step() {
        let got = points(&[sample(0, 10.0, 100, 1000), sample(5, 30.0, 300, 1500), sample(10, 50.0, 500, 1600)], 600);
        assert_eq!(got.len(), 2);
        assert_eq!((got[0].cpu_percent, got[0].memory_bytes, got[0].disk_bytes), (20.0, 200, 105));
        assert_eq!((got[0].network_rx_bytes, got[0].network_tx_bytes), (500, 1000));
        assert_eq!((got[1].cpu_percent, got[1].network_rx_bytes), (50.0, 100));
        assert_eq!((got[0].network_seconds, got[1].network_seconds), (300, 300));
        assert_eq!((got[1].at - got[0].at).num_seconds(), 600);
    }

    #[test]
    fn a_restart_starts_the_network_counters_again() {
        let got = points(&[sample(0, 0.0, 0, 9000), sample(10, 0.0, 0, 400), sample(20, 0.0, 0, 900)], 600);
        assert_eq!(got.iter().map(|p| p.network_rx_bytes).collect::<Vec<_>>(), [0, 400, 500]);
    }

    #[test]
    fn nothing_measured_gives_no_points() {
        assert!(points(&[], 600).is_empty());
    }
}
