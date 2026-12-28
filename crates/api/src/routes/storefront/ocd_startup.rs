//! How an app or a game server starts: its command, and which version of Java, Node.js or the like runs it.

use std::collections::BTreeMap;

use axum::extract::{Path, State};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;
use vaultscope_connectors::ocd_engine::PelicanServerAttributes;

use super::ocd_backups::managed_server;
use super::ocd_variables::LOAD;
use crate::activity::by_customer;
use crate::auth::AuthCustomer;
use crate::error::ApiError;
use crate::state::AppState;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(get_instance_startup, change_instance_runtime))
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct Startup {
    /// As the panel has it, with placeholders such as `{{SERVER_MEMORY}}`, without the part that loads the customer's own variables. Empty for databases, whose command holds a password.
    command: Option<String>,
    /// The image it runs in.
    image: Option<String>,
    /// The images it can be switched to. Empty for databases and ready-made apps, which work only in their own.
    choices: Vec<Runtime>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub(crate) struct Runtime {
    /// Such as "Java 21".
    name: String,
    image: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub(crate) struct ChooseRuntime {
    /// One of `choices`.
    image: String,
}

/// What this server can be switched to: other images of the same maker and kind, and only if it runs in one of them now.
fn choices(egg: &Value, now: Option<&str>) -> Vec<Runtime> {
    let mut all: Vec<Runtime> = egg
        .get("docker_images")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(name, image)| Some(Runtime { name: name.clone(), image: image.as_str()?.to_string() }))
        .collect();
    if all.len() < 2 || !all.iter().any(|r| Some(r.image.as_str()) == now) {
        return Vec::new();
    }
    // Newest first: "Java 25" before "Java 8".
    let version = |name: &str| -> Vec<u32> { name.split(|c: char| !c.is_ascii_digit()).filter_map(|n| n.parse().ok()).collect() };
    all.sort_by(|a, b| version(&b.name).cmp(&version(&a.name)).then_with(|| a.name.cmp(&b.name)));
    all
}

pub(super) fn container<'a>(server: &'a PelicanServerAttributes, key: &str) -> Option<&'a str> {
    server.container.get(key).and_then(Value::as_str).filter(|s| !s.is_empty())
}

/// The settings of the app as the panel has them. A change of the start has to send them along.
pub(super) fn environment(server: &PelicanServerAttributes) -> BTreeMap<String, String> {
    server
        .container
        .get("environment")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string())))
        .collect()
}

/// How it starts, and what it can be switched to.
#[utoipa::path(
    get,
    path = "/instances/{id}/startup",
    tag = "Storefront OCD",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses((status = 200, body = Startup))
)]
pub(crate) async fn get_instance_startup(auth: AuthCustomer, State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<Json<Startup>, ApiError> {
    let (engine, srv, server, _) = managed_server(&state, auth.0.sub, id).await?;
    let now = engine.get_server(server).await?;
    let image = container(&now, "image").map(str::to_string);
    let kind = kind(&state, srv.ocd_template_slug.as_deref()).await?;
    let command = container(&now, "startup_command").filter(|_| kind != Kind::Database).map(|c| c.strip_prefix(LOAD).unwrap_or(c).to_string());
    let choices = match kind {
        Kind::Runtime => choices(&engine.get_egg_raw_with_variables(now.egg).await?, image.as_deref()),
        _ => vec![],
    };
    Ok(Json(Startup { command, choices, image }))
}

#[derive(PartialEq, Eq)]
enum Kind {
    /// Runs whatever the customer brings, or a game: here the version of Java or Node.js is theirs to choose.
    Runtime,
    Database,
    /// A ready-made app, which works only in its own image.
    App,
}

async fn kind(state: &AppState, slug: Option<&str>) -> Result<Kind, ApiError> {
    let category: Option<String> = sqlx::query_scalar("SELECT category FROM ocd_app_templates WHERE slug = $1").bind(slug).fetch_optional(&state.db).await?;
    Ok(match category.as_deref() {
        Some("Developer Runtimes" | "Game Servers") => Kind::Runtime,
        Some(c) if c.starts_with("Database") => Kind::Database,
        // Nothing is said about what isn't known.
        None => Kind::Database,
        Some(_) => Kind::App,
    })
}

/// Switches to another version. A running server restarts for it.
#[utoipa::path(
    put,
    path = "/instances/{id}/startup",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = ChooseRuntime,
    responses((status = 200, description = "Set. `restarting` says whether it restarts now", body = Value), (status = 400, body = crate::openapi::ErrorResponse))
)]
pub(crate) async fn change_instance_runtime(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<ChooseRuntime>,
) -> Result<Json<Value>, ApiError> {
    let (engine, srv, server, _) = managed_server(&state, auth.0.sub, id).await?;
    let now = engine.get_server(server).await?;
    if now.status.as_ref().and_then(|v| v.as_str()).is_some() {
        return Err(ApiError::BadRequest("The server is being installed or restored right now. Try again once that is done.".into()));
    }
    let offered = match kind(&state, srv.ocd_template_slug.as_deref()).await? {
        Kind::Database | Kind::App => vec![],
        Kind::Runtime => choices(&engine.get_egg_raw_with_variables(now.egg).await?, container(&now, "image")),
    };
    let chosen = offered.into_iter().find(|r| r.image == payload.image).ok_or_else(|| ApiError::BadRequest("This version isn't available for this server.".into()))?;
    if container(&now, "image") == Some(chosen.image.as_str()) {
        return Ok(Json(serde_json::json!({ "ok": true, "restarting": false })));
    }
    engine.update_server_startup(server, None, &environment(&now), now.egg, Some(&chosen.image)).await?;
    by_customer(&state, &auth.0, "services", "runtime_changed", id, format!("Switched \"{}\" to {}", srv.name, chosen.name));
    let restarting = engine.get_wings_server_state(server).await.is_ok_and(|s| s == "running");
    if restarting {
        engine.wings_power_action(server, "restart").await.map_err(|e| {
            tracing::warn!("Restart after a new runtime failed for {id}: {e}");
            ApiError::BadRequest("The version is set, but the restart failed. Restart the server yourself.".into())
        })?;
        crate::service_stream::follow(state.db.clone(), engine.clone(), server, id, "restart");
    }
    Ok(Json(serde_json::json!({ "ok": true, "restarting": restarting })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn offers_other_versions_only_from_a_known_one() {
        let egg = json!({ "docker_images": { "Java 8": "y:java_8", "Java 25": "y:java_25", "Java 21": "y:java_21" } });
        let names: Vec<String> = choices(&egg, Some("y:java_21")).into_iter().map(|r| r.name).collect();
        assert_eq!(names, ["Java 25", "Java 21", "Java 8"]);
        // Set by our staff to something of its own.
        assert!(choices(&egg, Some("own:1")).is_empty() && choices(&egg, None).is_empty());
        assert!(choices(&json!({ "docker_images": { "One": "y:1" } }), Some("y:1")).is_empty());
    }
}
