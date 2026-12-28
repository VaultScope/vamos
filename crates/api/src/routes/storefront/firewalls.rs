//! Firewalls a customer writes once and puts onto any number of their servers. What the rules mean
//! at Hetzner is in the connector's `firewall.rs`.

use axum::extract::{Path, State};
use axum::Json;
use serde::{Deserialize, Serialize};
use sqlx::types::Json as Stored;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;
use vaultscope_connectors::firewall::{fits_robot, network, Rule, Unfit};
use vaultscope_connectors::hetzner_live::error_code;
use vaultscope_db::models::Service;

use super::servers::{explain, only_by_hand, resource, running_server};
use crate::activity::by_customer;
use crate::auth::AuthCustomer;
use crate::error::ApiError;
use crate::openapi::{ErrorResponse, OkResponse};
use crate::servers::{hetzner_cloud, machine, Machine};
use crate::state::AppState;

const MOST_FIREWALLS: i64 = 20;
const MOST_RULES: usize = 30;
const MOST_SOURCES: usize = 50;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(list_firewalls, add_firewall)).routes(routes!(change_firewall, delete_firewall))
}

/// Below `/services`.
pub fn of_a_server() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(set_server_firewall))
}

/// Something that is let in. Whatever no rule names is turned away.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub(crate) struct FirewallRule {
    /// `tcp`, `udp` or `icmp` (ping).
    protocol: String,
    /// One port or a range, such as `443` or `8000-8100`. Empty for `icmp`.
    ports: Option<String>,
    /// Addresses and networks, such as `203.0.113.7` or `2001:db8::/64`. Empty for everybody.
    #[serde(default)]
    sources: Vec<String>,
    #[serde(default)]
    note: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub(crate) struct WriteFirewall {
    name: String,
    rules: Vec<FirewallRule>,
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct Firewall {
    id: Uuid,
    name: String,
    rules: Vec<FirewallRule>,
    /// The servers that have it.
    servers: Vec<Uuid>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub(crate) struct ChosenFirewall {
    /// Empty for none.
    firewall_id: Option<Uuid>,
}

#[derive(sqlx::FromRow)]
struct Row {
    id: Uuid,
    name: String,
    rules: Stored<Vec<Rule>>,
    cloud_id: Option<String>,
}

impl From<Rule> for FirewallRule {
    fn from(r: Rule) -> Self {
        Self { protocol: r.protocol, ports: r.ports, sources: r.sources, note: r.note }
    }
}

fn wrong(text: impl Into<String>) -> ApiError {
    ApiError::BadRequest(text.into())
}

fn gone() -> ApiError {
    ApiError::NotFound("This firewall doesn't exist any more.".into())
}

/// `443` or `8000 - 8100`, without spaces and leading zeros.
fn ports(text: &str) -> Option<String> {
    let port = |p: &str| p.trim().parse::<u16>().ok().filter(|p| *p > 0);
    match text.split_once('-') {
        Some((from, to)) => {
            let (from, to) = (port(from)?, port(to)?);
            (from < to).then(|| format!("{from}-{to}"))
        }
        None => port(text).map(|p| p.to_string()),
    }
}

fn read(rules: Vec<FirewallRule>) -> Result<Vec<Rule>, ApiError> {
    if rules.len() > MOST_RULES {
        return Err(wrong(format!("A firewall has at most {MOST_RULES} rules.")));
    }
    let mut all: Vec<Rule> = Vec::new();
    for r in rules {
        let ports = match r.protocol.as_str() {
            "icmp" => None,
            "tcp" | "udp" => Some(r.ports.as_deref().and_then(ports).ok_or_else(|| wrong("Enter a port from 1 to 65535, or a range such as 8000-8100."))?),
            _ => return Err(wrong("A rule is for tcp, udp or icmp.")),
        };
        if r.sources.len() > MOST_SOURCES {
            return Err(wrong(format!("A rule has at most {MOST_SOURCES} addresses.")));
        }
        let mut sources = Vec::new();
        for source in &r.sources {
            let one = network(source).ok_or_else(|| wrong(format!("\"{}\" isn't an address or a network.", source.trim().chars().take(60).collect::<String>())))?;
            if !sources.contains(&one) {
                sources.push(one);
            }
        }
        let note: String = r.note.trim().chars().filter(|c| !c.is_control()).take(60).collect();
        all.push(Rule { protocol: r.protocol, ports, sources, note });
    }
    Ok(all)
}

fn name_of(raw: &str) -> Result<String, ApiError> {
    let name = raw.trim();
    if name.is_empty() || name.chars().count() > 60 || name.chars().any(char::is_control) {
        return Err(wrong("Give it a name of up to 60 characters."));
    }
    Ok(name.to_string())
}

fn unfit(e: Unfit) -> ApiError {
    wrong(match e {
        Unfit::TooMany(are, most) => format!("A dedicated server takes at most {most} rules, and this would be {are}. A port that is open to everybody counts twice, for IPv4 and IPv6, and otherwise every address counts."),
        Unfit::Ipv6Source => "On a dedicated server, a rule can only be limited to IPv4 addresses.".into(),
    })
}

/// The servers that have a firewall and are still there, with who runs them.
async fn servers_with(tx: &mut sqlx::PgConnection, firewall: Uuid) -> Result<Vec<(Service, String)>, ApiError> {
    let services: Vec<Service> =
        sqlx::query_as("SELECT s.* FROM services s JOIN service_firewalls f ON f.service_id = s.id WHERE f.firewall_id = $1 AND s.status::text <> 'terminated'").bind(firewall).fetch_all(&mut *tx).await?;
    let mut all = Vec::new();
    for service in services {
        let provider: String = sqlx::query_scalar("SELECT provider FROM products WHERE id = $1").bind(service.product_id).fetch_optional(&mut *tx).await?.unwrap_or_default();
        all.push((service, provider));
    }
    Ok(all)
}

/// The firewall itself, held until the end of the transaction so that two requests don't create it twice at Hetzner.
async fn held(tx: &mut sqlx::PgConnection, customer: Uuid, id: Uuid) -> Result<Row, ApiError> {
    sqlx::query_as("SELECT id, name, rules, cloud_id FROM customer_firewalls WHERE id = $1 AND customer_id = $2 FOR UPDATE").bind(id).bind(customer).fetch_optional(tx).await?.ok_or_else(gone)
}

/// The firewalls of the account
#[utoipa::path(get, path = "/", tag = "Storefront Servers", security(("bearer_auth" = [])), responses((status = 200, body = Vec<Firewall>)))]
pub(crate) async fn list_firewalls(auth: AuthCustomer, State(state): State<AppState>) -> Result<Json<Vec<Firewall>>, ApiError> {
    let rows: Vec<Row> = sqlx::query_as("SELECT id, name, rules, cloud_id FROM customer_firewalls WHERE customer_id = $1 ORDER BY lower(name), created_at").bind(auth.0.sub).fetch_all(&state.db).await?;
    let on: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT f.firewall_id, s.id FROM service_firewalls f JOIN services s ON s.id = f.service_id WHERE s.customer_id = $1 AND s.status::text <> 'terminated' ORDER BY lower(s.name)",
    )
    .bind(auth.0.sub)
    .fetch_all(&state.db)
    .await?;
    let servers = |id: Uuid| on.iter().filter(|(f, _)| *f == id).map(|(_, s)| *s).collect();
    Ok(Json(rows.into_iter().map(|r| Firewall { id: r.id, name: r.name, rules: r.rules.0.into_iter().map(Into::into).collect(), servers: servers(r.id) }).collect()))
}

/// Writes a new firewall
///
/// It does nothing until a server has it.
#[utoipa::path(
    post,
    path = "/",
    tag = "Storefront Servers",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    request_body = WriteFirewall,
    responses((status = 200, body = Firewall), (status = 400, description = "Something about the rules is wrong", body = ErrorResponse))
)]
pub(crate) async fn add_firewall(auth: AuthCustomer, State(state): State<AppState>, Json(new): Json<WriteFirewall>) -> Result<Json<Firewall>, ApiError> {
    let name = name_of(&new.name)?;
    let rules = read(new.rules)?;
    let id: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO customer_firewalls (customer_id, name, rules) SELECT $1, $2, $3 WHERE (SELECT count(*) FROM customer_firewalls WHERE customer_id = $1) < $4 RETURNING id",
    )
    .bind(auth.0.sub)
    .bind(&name)
    .bind(Stored(&rules))
    .bind(MOST_FIREWALLS)
    .fetch_optional(&state.db)
    .await?;
    let id = id.ok_or_else(|| wrong(format!("You can have up to {MOST_FIREWALLS} firewalls. Delete one first.")))?;
    by_customer(&state, &auth.0, "services", "firewall_added", id, format!("Created the firewall \"{name}\""));
    Ok(Json(Firewall { id, name, rules: rules.into_iter().map(Into::into).collect(), servers: Vec::new() }))
}

/// Changes a firewall on all servers that have it
#[utoipa::path(
    put,
    path = "/{id}",
    tag = "Storefront Servers",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Firewall ID")),
    request_body = WriteFirewall,
    responses((status = 200, body = Firewall), (status = 400, description = "Something about the rules is wrong, or a server can't have them", body = ErrorResponse), (status = 404, body = ErrorResponse))
)]
pub(crate) async fn change_firewall(auth: AuthCustomer, State(state): State<AppState>, Path(id): Path<Uuid>, Json(new): Json<WriteFirewall>) -> Result<Json<Firewall>, ApiError> {
    let name = name_of(&new.name)?;
    let rules = read(new.rules)?;
    let mut tx = state.db.begin().await?;
    let old = held(&mut tx, auth.0.sub, id).await?;
    let servers = servers_with(&mut tx, id).await?;
    if rules != old.rules.0 {
        let robots: Vec<_> = servers.iter().filter_map(|(s, provider)| match machine(&state, provider, s) { Machine::Robot(api) => Some((api, s)), _ => None }).collect();
        if !robots.is_empty() {
            fits_robot(&rules).map_err(unfit)?;
        }
        if let Some(cloud) = &old.cloud_id {
            let api = hetzner_cloud(&state.config).ok_or_else(only_by_hand)?;
            api.set_firewall_rules(cloud, &rules).await.map_err(|e| explain(e, "firewall"))?;
        }
        for (api, server) in robots {
            api.set_firewall(resource(server), Some(&rules)).await.map_err(|e| explain(e, "firewall"))?;
        }
    }
    sqlx::query("UPDATE customer_firewalls SET name = $2, rules = $3, updated_at = now() WHERE id = $1").bind(id).bind(&name).bind(Stored(&rules)).execute(&mut *tx).await?;
    tx.commit().await?;
    by_customer(&state, &auth.0, "services", "firewall_changed", id, format!("Changed the firewall \"{name}\""));
    Ok(Json(Firewall { id, name, rules: rules.into_iter().map(Into::into).collect(), servers: servers.iter().map(|(s, _)| s.id).collect() }))
}

/// Deletes a firewall that no server has
#[utoipa::path(
    delete,
    path = "/{id}",
    tag = "Storefront Servers",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Firewall ID")),
    responses((status = 200, body = OkResponse), (status = 400, description = "A server still has it", body = ErrorResponse), (status = 404, body = ErrorResponse))
)]
pub(crate) async fn delete_firewall(auth: AuthCustomer, State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<Json<OkResponse>, ApiError> {
    let mut tx = state.db.begin().await?;
    let old = held(&mut tx, auth.0.sub, id).await?;
    if !servers_with(&mut tx, id).await?.is_empty() {
        return Err(wrong("Take this firewall off your servers first."));
    }
    sqlx::query("DELETE FROM service_firewalls WHERE firewall_id = $1").bind(id).execute(&mut *tx).await?;
    // `tidy` deletes what is left of it at Hetzner.
    sqlx::query(if old.cloud_id.is_some() { "UPDATE customer_firewalls SET customer_id = NULL, updated_at = now() WHERE id = $1" } else { "DELETE FROM customer_firewalls WHERE id = $1" }).bind(id).execute(&mut *tx).await?;
    tx.commit().await?;
    by_customer(&state, &auth.0, "services", "firewall_deleted", id, format!("Deleted the firewall \"{}\"", old.name));
    Ok(Json(OkResponse { ok: true }))
}

/// Puts a firewall onto a server, or takes it off
#[utoipa::path(
    put,
    path = "/{id}/server/firewall",
    tag = "Storefront Servers",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = ChosenFirewall,
    responses((status = 200, body = OkResponse), (status = 400, description = "This server can't have it right now", body = ErrorResponse), (status = 404, body = ErrorResponse))
)]
pub(crate) async fn set_server_firewall(auth: AuthCustomer, State(state): State<AppState>, Path(id): Path<Uuid>, Json(chosen): Json<ChosenFirewall>) -> Result<Json<OkResponse>, ApiError> {
    let (service, machine) = running_server(&state, &auth, id).await?;
    let server = resource(&service);
    let mut tx = state.db.begin().await?;
    // One change at a time for each server.
    sqlx::query("SELECT 1 FROM services WHERE id = $1 FOR NO KEY UPDATE").bind(id).execute(&mut *tx).await?;
    let new = match chosen.firewall_id {
        Some(firewall) => Some(held(&mut tx, auth.0.sub, firewall).await?),
        None => None,
    };
    let old: Option<(Uuid, String, Option<String>)> =
        sqlx::query_as("SELECT f.id, f.name, f.cloud_id FROM service_firewalls s JOIN customer_firewalls f ON f.id = s.firewall_id WHERE s.service_id = $1").bind(id).fetch_optional(&mut *tx).await?;
    if new.is_none() && old.is_none() {
        return Ok(Json(OkResponse { ok: true }));
    }
    let said = |e| explain(e, "firewall");
    match &machine {
        Machine::Cloud(api) => {
            if let Some(new) = &new {
                let cloud = match &new.cloud_id {
                    Some(cloud) => cloud.clone(),
                    None => {
                        let cloud = api.create_firewall(&format!("vs-{}", Uuid::now_v7().simple()), &new.rules).await.map_err(said)?;
                        // Kept even if the next step fails, or nobody would know of it any more.
                        sqlx::query("UPDATE customer_firewalls SET cloud_id = $2, updated_at = now() WHERE id = $1").bind(new.id).bind(&cloud).execute(&mut *tx).await?;
                        cloud
                    }
                };
                if let Err(e) = api.put_firewall_on(&cloud, server).await {
                    tx.commit().await?;
                    return Err(said(e));
                }
            }
            // The old one goes last, so that the server is never without.
            if let Some((_, _, Some(cloud))) = old.as_ref().filter(|(old, ..)| new.as_ref().is_none_or(|n| n.id != *old)) {
                if let Err(e) = api.take_firewall_off(cloud, server).await {
                    tx.commit().await?;
                    return Err(said(e));
                }
            }
        }
        Machine::Robot(api) => {
            if let Some(new) = &new {
                fits_robot(&new.rules).map_err(unfit)?;
            }
            api.set_firewall(server, new.as_ref().map(|n| n.rules.0.as_slice())).await.map_err(said)?;
        }
        Machine::Elsewhere => return Err(only_by_hand()),
    }
    match &new {
        Some(new) => sqlx::query("INSERT INTO service_firewalls (service_id, firewall_id) VALUES ($1, $2) ON CONFLICT (service_id) DO UPDATE SET firewall_id = EXCLUDED.firewall_id").bind(id).bind(new.id).execute(&mut *tx).await?,
        None => sqlx::query("DELETE FROM service_firewalls WHERE service_id = $1").bind(id).execute(&mut *tx).await?,
    };
    // `tidy` leaves both alone for a while.
    sqlx::query("UPDATE customer_firewalls SET updated_at = now() WHERE id = $1 OR id = $2").bind(new.as_ref().map(|n| n.id)).bind(old.as_ref().map(|o| o.0)).execute(&mut *tx).await?;
    tx.commit().await?;
    let detail = match (&new, &old) {
        (Some(new), _) => format!("Put the firewall \"{}\" onto \"{}\"", new.name, service.name),
        (None, old) => format!("Took the firewall \"{}\" off \"{}\"", old.as_ref().map_or("", |o| o.1.as_str()), service.name),
    };
    by_customer(&state, &auth.0, "services", if new.is_some() { "firewall_on" } else { "firewall_off" }, id, detail);
    Ok(Json(OkResponse { ok: true }))
}

/// Deletes firewalls at Hetzner that no cloud server has any more, because it allows only 50 in
/// all, and with them those of closed accounts.
pub async fn tidy(state: &AppState) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM service_firewalls f USING services s WHERE s.id = f.service_id AND s.status::text = 'terminated'").execute(&state.db).await?;
    if let Some(api) = hetzner_cloud(&state.config) {
        let unused: Vec<Uuid> = sqlx::query_scalar(
            "SELECT f.id FROM customer_firewalls f WHERE f.cloud_id IS NOT NULL AND f.updated_at < now() - interval '10 minutes' AND NOT EXISTS (
                SELECT 1 FROM service_firewalls x JOIN services s ON s.id = x.service_id JOIN products p ON p.id = s.product_id WHERE x.firewall_id = f.id AND p.provider = 'hetzner_cloud')",
        )
        .fetch_all(&state.db)
        .await?;
        for id in unused {
            let mut tx = state.db.begin().await?;
            // Somebody may have put it onto a server in the meantime.
            let cloud: Option<String> = sqlx::query_scalar("SELECT cloud_id FROM customer_firewalls WHERE id = $1 AND updated_at < now() - interval '10 minutes' FOR UPDATE SKIP LOCKED").bind(id).fetch_optional(&mut *tx).await?.flatten();
            let Some(cloud) = cloud else { continue };
            match api.delete_firewall(&cloud).await {
                Ok(()) => {
                    sqlx::query("UPDATE customer_firewalls SET cloud_id = NULL WHERE id = $1").bind(id).execute(&mut *tx).await?;
                    tx.commit().await?;
                }
                // A server that is being deleted may still have it. Then next time.
                Err(e) => tracing::warn!(firewall = %id, code = ?error_code(&e), "a firewall could not be deleted at Hetzner: {e}"),
            }
        }
    }
    sqlx::query("DELETE FROM customer_firewalls WHERE customer_id IS NULL AND cloud_id IS NULL AND NOT EXISTS (SELECT 1 FROM service_firewalls x WHERE x.firewall_id = customer_firewalls.id)").execute(&state.db).await?;
    Ok(())
}

pub async fn run(state: AppState, mut shutdown: tokio::sync::watch::Receiver<bool>) {
    loop {
        tokio::select! {
            _ = tokio::time::sleep(std::time::Duration::from_secs(15 * 60)) => {}
            _ = shutdown.changed() => return,
        }
        if let Err(e) = tidy(&state).await {
            tracing::warn!("Firewalls were not tidied up: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_are_one_or_a_range() {
        assert_eq!(ports(" 0443 ").as_deref(), Some("443"));
        assert_eq!(ports("8000 - 8100").as_deref(), Some("8000-8100"));
        for bad in ["", "0", "65536", "90-80", "80-80", "80,443", "http", "-1"] {
            assert_eq!(ports(bad), None, "{bad}");
        }
    }
}
