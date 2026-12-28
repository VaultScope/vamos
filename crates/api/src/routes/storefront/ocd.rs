use std::collections::{BTreeMap, HashSet};

use axum::extract::{Path, Query, State};
use axum::http::{header::CONTENT_TYPE, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use subtle::ConstantTimeEq;
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::activity::by_customer;
use crate::auth::AuthCustomer;
use crate::error::ApiError;
use crate::ocd_versions::UpdateBy;
use crate::openapi::{ErrorResponse, OkResponse};
use crate::state::AppState;
use vaultscope_connectors::ocd_engine::{
    self,
    generate_portable_stack_bundle, is_valid_srv_service, parse_custom_compose_yaml, sanitize_compose_identifier,
    OcdComposeAppSpec, PortableStackBundle,
};
use vaultscope_db::models::{
    OcdAppTemplate, OcdDomain, OcdDomainAddon, OcdGroup, OcdMigration, OcdTargetNode, Product,
    Service, ServiceStatus,
};

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_app_templates))
        .routes(routes!(list_game_templates))
        .routes(routes!(get_app_template))
        .routes(routes!(parse_custom_compose))
        .routes(routes!(list_groups, create_group))
        .routes(routes!(update_group, delete_group))
        .routes(routes!(group_power_action))
        .routes(routes!(list_target_nodes, create_target_node))
        .routes(routes!(verify_target_node, delete_target_node))
        .routes(routes!(list_migrations, start_migration))
        .routes(routes!(get_migration))
        .routes(routes!(export_portable_bundle))
        .routes(routes!(assign_service_group))
        .routes(routes!(update_instance_env))
        .routes(routes!(get_instance_logs))
        .routes(routes!(get_pelican_server_info))
        .routes(routes!(reinstall_pelican_instance))
        .routes(routes!(get_instance_version))
        .routes(routes!(update_instance_version))
        .routes(routes!(list_instance_databases, create_instance_database))
        .routes(routes!(reset_instance_database_password, delete_instance_database))
        .routes(routes!(get_instance_database_password))
        .routes(routes!(list_ocd_domains, create_ocd_domain))
        .routes(routes!(verify_ocd_domain, delete_ocd_domain))
        .routes(routes!(set_primary_ocd_domain))
        .routes(routes!(create_ocd_domain_addon_payment_intent))
        .routes(routes!(activate_ocd_domain_addon, cancel_ocd_domain_addon))
}

/// Internal proxy sync & On-Demand TLS `ask` routes (`GET /api/storefront/ocd/domains/{ingress-sync,tls-ask}`).
/// Mounted separately from the storefront 120/min customer limiter so unauthenticated SNI floods cannot starve TLS/ingress.
pub fn ingress_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(ocd_ingress_sync))
        .routes(routes!(ocd_tls_ask))
}

#[derive(Deserialize, Default, IntoParams)]
pub(crate) struct AppListParams {
    category: Option<String>,
    search: Option<String>,
    /// Accepted for older clients; the list now only ever holds deployable apps.
    #[allow(dead_code)]
    managed_only: Option<bool>,
}

fn parse_leading_number(raw: &str) -> Option<f64> {
    let mut started = false;
    let mut buf = String::new();
    for ch in raw.trim().chars() {
        if ch.is_ascii_digit() || (ch == '.' && started) {
            started = true;
            buf.push(ch);
        } else if started {
            break;
        }
    }
    if buf.is_empty() {
        None
    } else {
        buf.parse::<f64>().ok()
    }
}

fn extract_product_spec_f64(specs: &Value, numeric_keys: &[&str], text_key: &str, scale_tb: bool, gb_to_mb: bool) -> Option<f64> {
    for k in numeric_keys {
        if let Some(v) = specs.get(*k) {
            if let Some(n) = v.as_f64() {
                if n > 0.0 {
                    return Some(n);
                }
            } else if let Some(s) = v.as_str() {
                if let Some(n) = s.trim().parse::<f64>().ok().filter(|n| *n > 0.0) {
                    return Some(n);
                }
            }
        }
    }
    if let Some(raw) = specs.get(text_key).and_then(|v| v.as_str()) {
        if let Some(val) = parse_leading_number(raw).filter(|n| *n > 0.0) {
            let upper = raw.to_ascii_uppercase();
            if gb_to_mb && upper.contains("GB") {
                return Some(val * 1024.0);
            }
            if scale_tb && upper.contains("TB") {
                return Some(val * 1024.0);
            }
            return Some(val);
        }
    }
    None
}

/// Validates that a product tier satisfies the hardware minimums declared on an OCD template.
pub(crate) fn check_product_specs_meet_ocd_template(
    product: &Product,
    tpl: &OcdAppTemplate,
) -> Result<(), ApiError> {
    let min_cpu = tpl.min_cpu_cores.to_string().parse::<f64>().unwrap_or(0.0);
    if min_cpu > 0.0 {
        if let Some(prod_cpu) = extract_product_spec_f64(
            &product.specs,
            &["cpu_cores", "vcpu", "cores"],
            "cpu",
            false,
            false,
        ) {
            if prod_cpu + 0.001 < min_cpu {
                return Err(ApiError::BadRequest(format!(
                    "Application '{}' requires at least {} vCPU cores, but '{}' provides {}.",
                    tpl.name, tpl.min_cpu_cores, product.name, prod_cpu
                )));
            }
        }
    }

    if tpl.min_ram_mb > 0 {
        if let Some(prod_ram_mb) = extract_product_spec_f64(
            &product.specs,
            &["ram_mb", "memory_mb"],
            "ram",
            false,
            true,
        ) {
            if prod_ram_mb + 1.0 < (tpl.min_ram_mb as f64) {
                return Err(ApiError::BadRequest(format!(
                    "Application '{}' requires at least {} MB RAM, but '{}' provides {} MB.",
                    tpl.name, tpl.min_ram_mb, product.name, prod_ram_mb as i64
                )));
            }
        }
    }

    let eff_disk_gb = product
        .quota_gb
        .filter(|q| *q > 0)
        .map(|q| q as f64)
        .or_else(|| {
            extract_product_spec_f64(
                &product.specs,
                &["disk_gb", "storage_gb", "quota_gb"],
                "disk",
                true,
                false,
            )
        });
    // Game servers get at least the game's disk whatever the plan (the connector raises it),
    // so the plans differ only by RAM and CPU.
    if tpl.min_disk_gb > 0 && !is_game_template(tpl) {
        if let Some(prod_disk_gb) = eff_disk_gb {
            if prod_disk_gb + 0.1 < (tpl.min_disk_gb as f64) {
                return Err(ApiError::BadRequest(format!(
                    "Application '{}' requires at least {} GB disk storage, but '{}' provides {} GB.",
                    tpl.name, tpl.min_disk_gb, product.name, prod_disk_gb as i64
                )));
            }
        }
    }

    Ok(())
}

pub(crate) fn is_disallowed_ocd_env_key(raw_key: &str) -> bool {
    let key = raw_key.trim();
    if key.is_empty() || key.len() > 64 {
        return true;
    }
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return true;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return true;
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return true;
    }
    let upper = key.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "OCD_APP_SLUG"
            | "APP_IMAGE"
            | "STARTUP_COMMAND"
            | "DOCKER_HOST"
            | "DOCKER_TLS_VERIFY"
            | "DOCKER_CERT_PATH"
            | "LD_PRELOAD"
            | "LD_LIBRARY_PATH"
            | "PATH"
            | "HOME"
            | "SHELL"
            | "USER"
            | "STARTUP"
            | "APP_VERSION"
            // Set by Pelican/Wings for every server. Other SERVER_* / NODE_* names are real app
            // settings (Redis `SERVER_PASSWORD`, Node.js `NODE_ARGS`), so only these are blocked.
            | "SERVER_MEMORY"
            | "SERVER_IP"
            | "SERVER_PORT"
            | "SERVER_UUID"
    ) {
        return true;
    }
    upper.starts_with("VAULTSCOPE_")
        || upper.starts_with("P_SERVER_")
        || upper.starts_with("ALLOCATION_")
        || upper.starts_with("PELICAN_")
}

/// Validates and sanitizes customer-supplied `config.env` maps for initial OCD order creation.
/// Why a catalog app can't run on the managed cluster right now (for example its egg is
/// broken), stored as `compose_template.managed_unavailable`. Separate from the licence flag
/// so customers get the real reason.
pub(crate) fn managed_unavailable_reason(t: &OcdAppTemplate) -> Option<String> {
    t.compose_template
        .get("managed_unavailable")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Loads every egg with its variables in one request, for the order-time check below. Called
/// before the order transaction opens, so no network I/O happens while the product row is
/// locked. `None` when the panel isn't connected or doesn't answer; the order then goes ahead
/// and provisioning repeats the check.
pub(crate) async fn prefetch_eggs_for_order(state: &AppState) -> Option<Vec<Value>> {
    let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
    if !engine.is_live_pelican() {
        return None;
    }
    let list: Value = engine
        .app_request_json(reqwest::Method::GET, "/eggs?include=variables&per_page=100", None)
        .await
        .ok()?;
    let eggs: Vec<Value> = list
        .get("data")?
        .as_array()?
        .iter()
        .filter_map(|e| e.get("attributes").cloned())
        .collect();
    (!eggs.is_empty()).then_some(eggs)
}

/// Rejects an OCD order whose settings the egg would refuse (for example a Postgres password
/// over the egg's 20-character limit), using the same builder provisioning uses with a
/// placeholder password so generated secrets pass. Pure: works on prefetched eggs.
pub(crate) fn check_order_env_against_eggs(
    eggs: Option<&[Value]>,
    egg_uuid: Option<&str>,
    egg_id: Option<i64>,
    app_slug: &str,
    env: &serde_json::Map<String, Value>,
    template_image: Option<&str>,
) -> Result<(), ApiError> {
    let Some(eggs) = eggs else {
        return Ok(());
    };
    let by_uuid = egg_uuid.map(str::trim).filter(|u| !u.is_empty()).and_then(|u| {
        eggs.iter().find(|e| {
            e.get("uuid").and_then(|v| v.as_str()).is_some_and(|x| x.eq_ignore_ascii_case(u))
        })
    });
    let egg = by_uuid.or_else(|| {
        egg_id.and_then(|id| eggs.iter().find(|e| e.get("id").and_then(|v| v.as_i64()) == Some(id)))
    });
    let Some(raw) = egg else {
        return Ok(());
    };
    let built = vaultscope_connectors::ocd_engine::build_egg_environment(
        Some(raw),
        app_slug,
        Some(env),
        template_image,
        "Placeholder0Password",
    );
    let vars = vaultscope_connectors::egg_env::egg_variables(raw);
    vaultscope_connectors::egg_env::validate_egg_environment(&vars, &built)
        .map_err(ApiError::BadRequest)
}

pub(crate) fn sanitize_ocd_order_env(
    raw_env: Option<&Value>,
    template: Option<&OcdAppTemplate>,
    allow_custom_keys: bool,
) -> Result<serde_json::Map<String, Value>, ApiError> {
    let mut sanitized = serde_json::Map::new();
    let Some(env_val) = raw_env else {
        return Ok(sanitized);
    };
    let env_obj = env_val.as_object().ok_or_else(|| {
        ApiError::BadRequest("OCD environment config must be a JSON object.".into())
    })?;
    if env_obj.len() > 64 {
        return Err(ApiError::BadRequest(
            "Maximum of 64 environment variables per container allowed.".into(),
        ));
    }

    let mut allowed_schema_keys: HashSet<String> = HashSet::new();
    if let Some(tpl) = template {
        if let Some(arr) = tpl.env_schema.as_array() {
            for item in arr {
                if let Some(k) = item
                    .get("key")
                    .or_else(|| item.get("env_variable"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    allowed_schema_keys.insert(k.to_string());
                }
            }
        }
    }

    for (raw_k, raw_v) in env_obj {
        let key = raw_k.trim();
        if is_disallowed_ocd_env_key(key) {
            // A reserved key the app's own catalog entry lists (the storefront sends every
            // listed key) is a catalog mistake, not the customer's: drop it, we set it ourselves.
            if allowed_schema_keys.contains(key) {
                continue;
            }
            return Err(ApiError::BadRequest(format!(
                "Environment variable '{}' is reserved or invalid.",
                key
            )));
        }
        let val_str = match raw_v {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => b.to_string(),
            Value::Null => String::new(),
            _ => {
                return Err(ApiError::BadRequest(format!(
                    "Environment variable '{}' must be a scalar value.",
                    key
                )));
            }
        };
        if val_str.len() > 8192 {
            return Err(ApiError::BadRequest(format!(
                "Value for environment variable '{}' exceeds 8192 characters.",
                key
            )));
        }
        if !allow_custom_keys && !allowed_schema_keys.is_empty() && !allowed_schema_keys.contains(key)
        {
            return Err(ApiError::BadRequest(format!(
                "Environment variable '{}' is not defined in the selected application template schema.",
                key
            )));
        }
        sanitized.insert(key.to_string(), Value::String(val_str));
    }

    Ok(sanitized)
}

/// Validates a customer-supplied `target_port` strictly against the non-privileged ports
/// actually allocated to the OCD service (`1024..=65535`).
pub(crate) fn collect_stored_ocd_ports(srv: &Service) -> Vec<i32> {
    let mut allocated_ports = Vec::new();
    if let Some(p) = srv
        .config
        .get("raw_response")
        .and_then(|r| r.get("assigned_port"))
        .and_then(|v| v.as_i64())
        .and_then(|p| i32::try_from(p).ok())
    {
        if (1024..=65535).contains(&p) && !allocated_ports.contains(&p) {
            allocated_ports.push(p);
        }
    }
    if let Some(p) = srv
        .ip
        .split_once(':')
        .and_then(|(_, port)| port.parse::<i32>().ok())
    {
        if (1024..=65535).contains(&p) && !allocated_ports.contains(&p) {
            allocated_ports.push(p);
        }
    }
    if let Some(p) = srv
        .hostname
        .split_once(':')
        .and_then(|(_, port)| port.parse::<i32>().ok())
    {
        if (1024..=65535).contains(&p) && !allocated_ports.contains(&p) {
            allocated_ports.push(p);
        }
    }
    allocated_ports
}

pub(crate) fn select_authoritative_ocd_ports(
    live_ports: Option<Vec<i32>>,
    stored_ports: Vec<i32>,
) -> Vec<i32> {
    live_ports.unwrap_or(stored_ports)
}

pub(crate) fn resolve_verified_ocd_target_port(
    allocated_ports: &[i32],
    requested_port: Option<i32>,
) -> Result<i32, ApiError> {
    let valid_ports: Vec<i32> = allocated_ports
        .iter()
        .copied()
        .filter(|p| (1024..=65535).contains(p))
        .collect();
    let Some(&default_port) = valid_ports.first() else {
        return Err(ApiError::BadRequest(
            "This OCD instance does not have an assigned container port yet. Please wait for provisioning to complete."
                .into(),
        ));
    };
    match requested_port {
        Some(p) if valid_ports.contains(&p) => Ok(p),
        Some(_) => Err(ApiError::BadRequest(
            "Requested target_port is not allocated to this OCD instance.".into(),
        )),
        None => Ok(default_port),
    }
}

/// Where a game server's names point: the node IP and game port players connect to, and the SRV
/// service its game looks up (Minecraft: `_minecraft._tcp`). `None` for apps, which the HTTPS
/// ingress serves.
pub(crate) struct GameRoute {
    pub ip: String,
    pub port: i32,
    pub srv_service: Option<String>,
}

pub(crate) async fn game_route_for_service(db: &sqlx::PgPool, srv: &Service) -> Result<Option<GameRoute>, ApiError> {
    let Some(slug) = srv.ocd_template_slug.as_deref() else {
        return Ok(None);
    };
    let template: Option<Value> =
        sqlx::query_scalar("SELECT compose_template FROM ocd_app_templates WHERE slug = $1 AND kind = 'game'")
            .bind(slug)
            .fetch_optional(db)
            .await?;
    let Some(template) = template else {
        return Ok(None);
    };
    let srv_service = template
        .pointer("/game/srv")
        .and_then(|v| v.as_str())
        .filter(|s| is_valid_srv_service(s))
        .map(str::to_string);
    let primary: Option<(String, i32)> = sqlx::query_as(
        "SELECT ip, port FROM service_ports WHERE service_id = $1 AND is_primary ORDER BY created_at LIMIT 1",
    )
    .bind(srv.id)
    .fetch_optional(db)
    .await?;
    let (ip, port) = match primary {
        Some(p) => p,
        None => {
            let (ip, port) = srv.ip.split_once(':').unwrap_or((srv.ip.as_str(), ""));
            (ip.to_string(), port.parse().unwrap_or(0))
        }
    };
    Ok(Some(GameRoute { ip, port, srv_service }))
}

pub(crate) async fn require_running_ocd_service(
    db: &sqlx::PgPool,
    service_id: Uuid,
    customer_id: Uuid,
) -> Result<(Service, Product), ApiError> {
    let srv: Service = sqlx::query_as(
        "SELECT * FROM services WHERE id = $1 AND customer_id = $2",
    )
    .bind(service_id)
    .bind(customer_id)
    .fetch_optional(db)
    .await?
    .ok_or_else(|| ApiError::NotFound("OCD service not found".into()))?;

    let product: Product = sqlx::query_as("SELECT * FROM products WHERE id = $1")
        .bind(srv.product_id)
        .fetch_optional(db)
        .await?
        .ok_or_else(|| ApiError::BadRequest("Associated product plan not found".into()))?;

    let is_ocd_service = matches!(product.category.to_lowercase().as_str(), "odp" | "ocd")
        || product.provider == "ocd_engine"
        || (srv.ocd_template_slug.is_some() && srv.ocd_target_node_id.is_some());
    if !is_ocd_service {
        return Err(ApiError::BadRequest(
            "Operation is only supported for OCD container instances.".into(),
        ));
    }

    if srv.status != ServiceStatus::Running {
        return Err(ApiError::BadRequest(
            "OCD instance must be running to perform this action.".into(),
        ));
    }

    Ok((srv, product))
}

/// True when a catalog app can be ordered on managed hosting right now: its licence allows it,
/// it has a Pelican egg, and it isn't marked unavailable.
/// True for Game Servers templates (`kind = 'game'`); those are ordered on the game tiers only.
pub(crate) fn is_game_template(t: &OcdAppTemplate) -> bool {
    t.kind == "game"
}

/// Game templates mark customer fields as `required` in `env_schema` (FiveM licence key,
/// modpack IDs). Checked at order time so a server is never created that can't start.
pub(crate) fn check_required_game_env(t: &OcdAppTemplate, env: Option<&Value>) -> Result<(), ApiError> {
    let Some(items) = t.env_schema.as_array() else {
        return Ok(());
    };
    for item in items {
        if item.get("required").and_then(|v| v.as_bool()) != Some(true) {
            continue;
        }
        let Some(key) = item.get("key").and_then(|v| v.as_str()) else {
            continue;
        };
        let filled = env
            .and_then(|e| e.get(key))
            .map(|v| match v {
                Value::String(s) => !s.trim().is_empty(),
                Value::Null => false,
                _ => true,
            })
            .unwrap_or(false);
        if !filled {
            let label = item.get("label").and_then(|v| v.as_str()).unwrap_or(key);
            return Err(ApiError::BadRequest(format!("{} needs: {}.", t.name, label)));
        }
    }
    Ok(())
}

/// True for the universal game server tiers (`category = 'gameserver'`).
pub(crate) fn is_game_product(product: &Product) -> bool {
    product.category.eq_ignore_ascii_case("gameserver")
}

pub(crate) fn is_managed_deployable(t: &OcdAppTemplate) -> bool {
    t.allow_managed_commercial
        && managed_unavailable_reason(t).is_none()
        && (t.compose_template.get("pelican_egg_uuid").and_then(|v| v.as_str()).is_some_and(|s| !s.is_empty())
            || t.compose_template.get("pelican_egg_id").and_then(|v| v.as_i64()).is_some())
}

/// A catalog entry plus the version a new server gets.
fn template_with_version(
    t: &OcdAppTemplate,
    eggs: &[Value],
    releases: &std::collections::HashMap<String, String>,
    builds: &crate::ocd_images::Builds,
) -> Value {
    let mut v = serde_json::to_value(t).unwrap_or_else(|_| json!({}));
    if let Some(obj) = v.as_object_mut() {
        obj.insert(
            "latest_version".into(),
            json!(crate::ocd_versions::latest_for_template(t, eggs, releases, builds)),
        );
        obj.insert("deployable".into(), json!(is_managed_deployable(t)));
    }
    v
}

/// Public Game Servers catalog: every game and server type, each with its rules (`game`:
/// EULA, minimum disk) and `deployable` false while it can't be ordered yet (CurseForge until
/// an API key is set). Plans are the `gameserver` products from `/catalog`; any plan whose RAM,
/// CPU and disk meet a type's minimums runs it.
#[utoipa::path(
    get,
    path = "/games",
    tag = "Storefront OCD",
    responses((status = 200, description = "Game server types with minimum specs and rules", body = Vec<OcdAppTemplate>))
)]
pub(crate) async fn list_game_templates(State(state): State<AppState>) -> Result<Json<Vec<Value>>, ApiError> {
    let templates: Vec<OcdAppTemplate> =
        sqlx::query_as("SELECT * FROM ocd_app_templates WHERE kind = 'game' ORDER BY featured DESC, name ASC")
            .fetch_all(&state.db)
            .await?;
    Ok(Json(
        templates
            .iter()
            .map(|t| {
                let mut v = serde_json::to_value(t).unwrap_or_else(|_| json!({}));
                if let Some(obj) = v.as_object_mut() {
                    // Only the customer-facing part of the deploy recipe.
                    let game = t.compose_template.get("game").cloned().unwrap_or_else(|| json!({}));
                    obj.insert(
                        "game".into(),
                        json!({
                            "game": game.get("game"),
                            "variant": game.get("variant"),
                            "eula": game.get("eula"),
                            "min_disk_gb": game.get("min_disk_gb"),
                            // SRV service the game looks up, so its subdomain works without a port.
                            "srv": game.get("srv"),
                            "ports": game.get("port_vars").and_then(|p| p.as_array()).map(|a| a.len() + 1).unwrap_or(1),
                        }),
                    );
                    obj.remove("compose_template");
                    obj.insert("deployable".into(), json!(is_managed_deployable(t)));
                    obj.insert("unavailable_reason".into(), json!(managed_unavailable_reason(t)));
                }
                v
            })
            .collect(),
    ))
}

/// Public OCD app catalog: apps that can be deployed now, with SPDX licence metadata and the
/// version a new server gets (`latest_version`).
#[utoipa::path(
    get,
    path = "/apps",
    tag = "Storefront OCD",
    params(AppListParams),
    responses((status = 200, description = "Deployable OCD apps with licence metadata and latest_version", body = Vec<OcdAppTemplate>))
)]
pub(crate) async fn list_app_templates(
    State(state): State<AppState>,
    Query(params): Query<AppListParams>,
) -> Result<Json<Vec<Value>>, ApiError> {
    let templates: Vec<OcdAppTemplate> =
        sqlx::query_as("SELECT * FROM ocd_app_templates WHERE kind = 'app' ORDER BY featured DESC, name ASC")
            .fetch_all(&state.db)
            .await?;

    let cat_filter = params.category.as_deref().map(str::trim).filter(|s| !s.is_empty() && *s != "all");
    let search_filter = params.search.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_lowercase);

    // Only apps a customer can actually deploy are listed: the self-hosted (own server) apps
    // have no deploy path yet, so listing them would sell something that can't be delivered.
    let filtered: Vec<OcdAppTemplate> = templates
        .into_iter()
        .filter(|t| {
            if !is_managed_deployable(t) {
                return false;
            }
            if let Some(cat) = cat_filter {
                if !t.category.eq_ignore_ascii_case(cat) {
                    return false;
                }
            }
            if let Some(ref q) = search_filter {
                let hay = format!(
                    "{} {} {} {} {}",
                    t.name.to_lowercase(),
                    t.slug.to_lowercase(),
                    t.category.to_lowercase(),
                    t.description.to_lowercase(),
                    t.spdx_license.to_lowercase()
                );
                if !hay.contains(q) {
                    return false;
                }
            }
            true
        })
        .collect();

    let eggs = crate::ocd_versions::cached_eggs(&state).await;
    let releases = crate::ocd_versions::latest_releases(&state.db).await;
    let builds = crate::ocd_images::known(&state.db).await;
    Ok(Json(filtered.iter().map(|t| template_with_version(t, &eggs, &releases, &builds)).collect()))
}

#[utoipa::path(
    get,
    path = "/apps/{slug}",
    tag = "Storefront OCD",
    params(("slug" = String, Path, description = "App template slug")),
    responses(
        (status = 200, description = "App template details", body = OcdAppTemplate),
        (status = 404, description = "Template not found", body = ErrorResponse)
    )
)]
pub(crate) async fn get_app_template(
    State(state): State<AppState>,
    Path(slug): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let tpl: OcdAppTemplate =
        sqlx::query_as("SELECT * FROM ocd_app_templates WHERE slug = $1")
            .bind(slug.trim().to_lowercase())
            .fetch_optional(&state.db)
            .await?
            .ok_or_else(|| ApiError::NotFound("OCD application template not found".into()))?;
    let eggs = crate::ocd_versions::cached_eggs(&state).await;
    let releases = crate::ocd_versions::latest_releases(&state.db).await;
    let builds = crate::ocd_images::known(&state.db).await;
    Ok(Json(template_with_version(&tpl, &eggs, &releases, &builds)))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct ParseCustomComposeRequest {
    yaml: String,
}

#[utoipa::path(
    post,
    path = "/parse-compose",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    request_body = ParseCustomComposeRequest,
    responses((status = 200, description = "Auto-detected variables, services, images, ports, and volumes from custom docker-compose.yml", body = Value))
)]
pub(crate) async fn parse_custom_compose(
    _auth: AuthCustomer,
    Json(payload): Json<ParseCustomComposeRequest>,
) -> Result<Json<Value>, ApiError> {
    if payload.yaml.len() > 256_000 {
        return Err(ApiError::BadRequest("Custom docker-compose.yml exceeds 256 KB limit".into()));
    }
    let parsed = parse_custom_compose_yaml(&payload.yaml);
    Ok(Json(serde_json::to_value(parsed).unwrap_or_else(|_| json!({}))))
}

#[derive(Serialize, ToSchema)]
pub struct OcdGroupWithServices {
    #[serde(flatten)]
    pub group: OcdGroup,
    pub service_count: usize,
    pub service_ids: Vec<Uuid>,
    pub target_node_name: Option<String>,
    pub target_host_ip: Option<String>,
}

#[utoipa::path(
    get,
    path = "/groups",
    tag = "Storefront OCD",
    security(("bearer_auth" = [])),
    responses((status = 200, description = "Customer OCD groups", body = Vec<OcdGroupWithServices>))
)]
pub(crate) async fn list_groups(
    auth: AuthCustomer,
    State(state): State<AppState>,
    api_key: Option<axum::Extension<crate::auth::AuthenticatedApiKey>>,
) -> Result<Json<Vec<OcdGroupWithServices>>, ApiError> {
    let groups: Vec<OcdGroup> = sqlx::query_as(
        "SELECT * FROM ocd_groups WHERE customer_id = $1 ORDER BY created_at ASC",
    )
    .bind(auth.0.sub)
    .fetch_all(&state.db)
    .await?;

    let should_redact_env = crate::auth::is_impersonated_session(&auth.0)
        || api_key.as_ref().is_some_and(|axum::Extension(key)| {
            !crate::auth::permissions::expand_grants(&key.scopes).contains("ocd:manage")
        });

    let mut services: Vec<(Uuid, Option<Uuid>)> = sqlx::query_as(
        "SELECT id, ocd_group_id FROM services WHERE customer_id = $1 AND status != 'terminated'::service_status",
    )
    .bind(auth.0.sub)
    .fetch_all(&state.db)
    .await?;
    // A key for some services sees only its own groups.
    let own = api_key.as_ref().and_then(|key| key.reach.as_ref()).map(|reach| reach.groups.clone());
    services.retain(|(id, _)| api_key.as_deref().is_none_or(|key| key.sees(*id)));

    let nodes: Vec<OcdTargetNode> = sqlx::query_as(
        "SELECT * FROM ocd_target_nodes WHERE customer_id = $1",
    )
    .bind(auth.0.sub)
    .fetch_all(&state.db)
    .await?;

    let out = groups
        .into_iter()
        .filter(|g| own.as_ref().is_none_or(|ids| ids.contains(&g.id)))
        .map(|mut g| {
            if should_redact_env {
                crate::auth::permissions::redact_ocd_group_shared_env(&mut g.shared_env);
            }
            let member_ids: Vec<Uuid> = services
                .iter()
                .filter_map(|(sid, gid)| if *gid == Some(g.id) { Some(*sid) } else { None })
                .collect();
            let linked_node = g
                .target_node_id
                .and_then(|nid| nodes.iter().find(|n| n.id == nid));
            OcdGroupWithServices {
                service_count: member_ids.len(),
                service_ids: member_ids,
                target_node_name: linked_node.map(|n| n.name.clone()),
                target_host_ip: linked_node.map(|n| n.host_ip.clone()),
                group: g,
            }
        })
        .collect();

    Ok(Json(out))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct CreateGroupPayload {
    name: String,
    description: Option<String>,
    target_node_id: Option<Uuid>,
    shared_env: Option<Value>,
    service_ids: Option<Vec<Uuid>>,
}

#[utoipa::path(
    post,
    path = "/groups",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    request_body = CreateGroupPayload,
    responses((status = 200, description = "OCD group created", body = OcdGroup))
)]
pub(crate) async fn create_group(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Json(payload): Json<CreateGroupPayload>,
) -> Result<Json<OcdGroup>, ApiError> {
    let name = payload.name.trim();
    if name.is_empty() || name.len() > 80 {
        return Err(ApiError::BadRequest("Group name must be 1..80 characters".into()));
    }
    let sanitized_shared_env = Value::Object(sanitize_ocd_order_env(
        payload.shared_env.as_ref(),
        None,
        true,
    )?);
    let base_slug = sanitize_compose_identifier(name, "ocd-group");
    let short_suffix = vaultscope_common::crypto::generate_random_secret(6).to_ascii_lowercase();
    let slug = format!("{}-{}", base_slug, short_suffix);
    let network_name = format!("vs_ocd_{}", base_slug);

    let mut target_type = "managed".to_string();
    if let Some(node_id) = payload.target_node_id {
        let node: Option<OcdTargetNode> = sqlx::query_as(
            "SELECT * FROM ocd_target_nodes WHERE id = $1 AND customer_id = $2",
        )
        .bind(node_id)
        .bind(auth.0.sub)
        .fetch_optional(&state.db)
        .await?;
        if let Some(n) = node {
            target_type = n.node_type;
        } else {
            return Err(ApiError::BadRequest("Invalid target VPS node".into()));
        }
    }

    let group: OcdGroup = sqlx::query_as(
        r#"INSERT INTO ocd_groups (customer_id, name, slug, description, network_name, target_type, target_node_id, shared_env)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
           RETURNING *"#,
    )
    .bind(auth.0.sub)
    .bind(name)
    .bind(&slug)
    .bind(payload.description.as_deref().unwrap_or("").trim())
    .bind(&network_name)
    .bind(&target_type)
    .bind(payload.target_node_id)
    .bind(sanitized_shared_env)
    .fetch_one(&state.db)
    .await?;

    if let Some(ref sids) = payload.service_ids {
        for sid in sids {
            sqlx::query(
                r#"UPDATE services
                   SET ocd_group_id = $1,
                       ocd_target_node_id = COALESCE($2, ocd_target_node_id),
                       updated_at = now()
                   WHERE id = $3
                     AND customer_id = $4
                     AND status != 'terminated'::service_status
                     AND (
                         (services.ocd_template_slug IS NOT NULL AND services.ocd_target_node_id IS NOT NULL)
                         OR EXISTS (
                             SELECT 1 FROM products p
                             WHERE p.id = services.product_id
                               AND (p.provider = 'ocd_engine' OR LOWER(p.category) IN ('odp', 'ocd'))
                         )
                     )"#,
            )
            .bind(group.id)
            .bind(payload.target_node_id)
            .bind(sid)
            .bind(auth.0.sub)
            .execute(&state.db)
            .await?;
        }
    }

    Ok(Json(group))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct UpdateGroupPayload {
    name: Option<String>,
    description: Option<String>,
    target_node_id: Option<Uuid>,
    shared_env: Option<Value>,
}

#[utoipa::path(
    put,
    path = "/groups/{id}",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "OCD Group ID")),
    request_body = UpdateGroupPayload,
    responses((status = 200, description = "OCD group updated", body = OcdGroup))
)]
pub(crate) async fn update_group(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<UpdateGroupPayload>,
) -> Result<Json<OcdGroup>, ApiError> {
    let sanitized_shared_env = match payload.shared_env.as_ref() {
        Some(v) => Some(Value::Object(sanitize_ocd_order_env(Some(v), None, true)?)),
        None => None,
    };

    let mut resolved_target_type: Option<String> = None;
    if let Some(node_id) = payload.target_node_id {
        let node: Option<OcdTargetNode> = sqlx::query_as(
            "SELECT * FROM ocd_target_nodes WHERE id = $1 AND customer_id = $2",
        )
        .bind(node_id)
        .bind(auth.0.sub)
        .fetch_optional(&state.db)
        .await?;
        let Some(n) = node else {
            return Err(ApiError::BadRequest("Invalid target VPS node".into()));
        };
        resolved_target_type = Some(n.node_type);
    }

    let group: OcdGroup = sqlx::query_as(
        r#"UPDATE ocd_groups
           SET name = COALESCE($1, name),
               description = COALESCE($2, description),
               target_node_id = COALESCE($3, target_node_id),
               target_type = COALESCE($7, target_type),
               shared_env = COALESCE($4, shared_env),
               updated_at = now()
           WHERE id = $5 AND customer_id = $6
           RETURNING *"#,
    )
    .bind(payload.name.as_deref().map(str::trim).filter(|s| !s.is_empty()))
    .bind(payload.description.as_deref())
    .bind(payload.target_node_id)
    .bind(sanitized_shared_env)
    .bind(id)
    .bind(auth.0.sub)
    .bind(resolved_target_type)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::NotFound("OCD group not found".into()))?;

    Ok(Json(group))
}

#[utoipa::path(
    delete,
    path = "/groups/{id}",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "OCD Group ID")),
    responses((status = 200, description = "OCD group deleted", body = OkResponse))
)]
pub(crate) async fn delete_group(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    sqlx::query("UPDATE services SET ocd_group_id = NULL WHERE ocd_group_id = $1 AND customer_id = $2")
        .bind(id)
        .bind(auth.0.sub)
        .execute(&state.db)
        .await?;

    let res = sqlx::query("DELETE FROM ocd_groups WHERE id = $1 AND customer_id = $2")
        .bind(id)
        .bind(auth.0.sub)
        .execute(&state.db)
        .await?;

    if res.rows_affected() == 0 {
        return Err(ApiError::NotFound("OCD group not found".into()));
    }
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct GroupActionPayload {
    action: String, // "start" | "stop" | "restart"
}

#[utoipa::path(
    post,
    path = "/groups/{id}/action",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "OCD Group ID")),
    request_body = GroupActionPayload,
    responses((status = 200, description = "Group action applied", body = Value))
)]
pub(crate) async fn group_power_action(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<GroupActionPayload>,
) -> Result<Json<Value>, ApiError> {
    let group: OcdGroup = sqlx::query_as(
        "SELECT * FROM ocd_groups WHERE id = $1 AND customer_id = $2",
    )
    .bind(id)
    .bind(auth.0.sub)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::NotFound("OCD group not found".into()))?;

    let action = payload.action.trim().to_lowercase();
    if !matches!(action.as_str(), "start" | "stop" | "restart") {
        return Err(ApiError::BadRequest("Action must be start, stop, or restart".into()));
    }

    let member_services: Vec<Service> = sqlx::query_as(
        "SELECT * FROM services WHERE ocd_group_id = $1 AND customer_id = $2 AND status != 'terminated'::service_status",
    )
    .bind(id)
    .bind(auth.0.sub)
    .fetch_all(&state.db)
    .await?;

    // Send the signal to every member that runs on the managed Pelican cluster and report
    // what really happened to each one.
    let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
    let mut results = Vec::with_capacity(member_services.len());
    let mut applied = 0usize;
    for svc in &member_services {
        let outcome = if svc.status == vaultscope_db::models::ServiceStatus::Suspended {
            "skipped: suspended".to_string()
        } else if !engine.is_live_pelican() {
            "skipped: managed cluster not connected".to_string()
        } else {
            match engine.parse_pelican_server_id(&svc.provider_resource_id) {
                None => "skipped: not on the managed cluster".to_string(),
                Some(pid) => match engine.wings_power_action(pid, &action).await {
                    Ok(()) => {
                        crate::service_stream::follow(state.db.clone(), engine.clone(), pid, svc.id, &action);
                        applied += 1;
                        "ok".to_string()
                    }
                    Err(e) => {
                        tracing::warn!("Group {} power {} failed for {}: {}", id, action, svc.id, e);
                        "failed".to_string()
                    }
                },
            }
        };
        results.push(json!({ "service_id": svc.id, "name": svc.name, "result": outcome }));
    }

    if applied > 0 {
        let detail = format!("Sent \"{action}\" to {applied} apps of the group \"{}\"", group.name);
        by_customer(&state, &auth.0, "services", &format!("group_{action}"), &group.name, detail);
    }

    Ok(Json(json!({
        "ok": applied == member_services.len(),
        "group_id": id,
        "action": action,
        "affected_instances": applied,
        "total_instances": member_services.len(),
        "results": results,
    })))
}

#[derive(Serialize, ToSchema)]
pub struct TargetNodesOverview {
    pub connected_nodes: Vec<OcdTargetNode>,
    pub discoverable_vaultscope_servers: Vec<DiscoverableVaultScopeServer>,
}

#[derive(Serialize, ToSchema)]
pub struct DiscoverableVaultScopeServer {
    pub service_id: Uuid,
    pub name: String,
    pub hostname: String,
    pub ip: String,
    pub category: String,
    pub already_linked: bool,
}

#[utoipa::path(
    get,
    path = "/nodes",
    tag = "Storefront OCD",
    security(("bearer_auth" = [])),
    responses((status = 200, description = "Connected VPS target nodes and auto-discovered VaultScope VPS/Dedicated servers", body = TargetNodesOverview))
)]
pub(crate) async fn list_target_nodes(
    auth: AuthCustomer,
    State(state): State<AppState>,
) -> Result<Json<TargetNodesOverview>, ApiError> {
    let connected_nodes: Vec<OcdTargetNode> = sqlx::query_as(
        "SELECT * FROM ocd_target_nodes WHERE customer_id = $1 ORDER BY created_at DESC",
    )
    .bind(auth.0.sub)
    .fetch_all(&state.db)
    .await?;

    let rows: Vec<(Uuid, String, String, String, String)> = sqlx::query_as(
        r#"SELECT s.id, s.name, s.hostname, s.ip, p.category
           FROM services s
           JOIN products p ON p.id = s.product_id
           WHERE s.customer_id = $1
             AND s.status = 'running'::service_status
             AND LOWER(p.category) NOT IN ('odp', 'ocd', 'storage', 'sftp')"#,
    )
    .bind(auth.0.sub)
    .fetch_all(&state.db)
    .await?;

    let discoverable = rows
        .into_iter()
        .map(|(service_id, name, hostname, ip, category)| {
            let already_linked = connected_nodes
                .iter()
                .any(|n| n.linked_service_id == Some(service_id));
            DiscoverableVaultScopeServer {
                service_id,
                name,
                hostname,
                ip,
                category,
                already_linked,
            }
        })
        .collect();

    Ok(Json(TargetNodesOverview {
        connected_nodes,
        discoverable_vaultscope_servers: discoverable,
    }))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct CreateTargetNodePayload {
    name: String,
    node_type: Option<String>, // "vaultscope_vps" | "external_vps"
    linked_service_id: Option<Uuid>,
    host_ip: Option<String>,
    ssh_port: Option<i32>,
    ssh_user: Option<String>,
    ssh_private_key: Option<String>,
}

#[utoipa::path(
    post,
    path = "/nodes",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    request_body = CreateTargetNodePayload,
    responses((status = 200, description = "Target VPS connected for OCD deployments & migrations", body = OcdTargetNode))
)]
pub(crate) async fn create_target_node(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Json(payload): Json<CreateTargetNodePayload>,
) -> Result<Json<OcdTargetNode>, ApiError> {
    let name = payload.name.trim();
    if name.is_empty() || name.len() > 80 {
        return Err(ApiError::BadRequest("Node name must be 1..80 characters".into()));
    }

    let (node_type, host_ip, linked_id) = if let Some(srv_id) = payload.linked_service_id {
        let srv: Service = sqlx::query_as(
            "SELECT * FROM services WHERE id = $1 AND customer_id = $2",
        )
        .bind(srv_id)
        .bind(auth.0.sub)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("Linked VaultScope VPS not found".into()))?;

        let ip = if !srv.ip.trim().is_empty() {
            srv.ip.trim().to_string()
        } else if !srv.hostname.trim().is_empty() {
            srv.hostname.trim().to_string()
        } else {
            return Err(ApiError::BadRequest("Selected VaultScope server does not have an assigned IP yet".into()));
        };
        ("vaultscope_vps".to_string(), ip, Some(srv_id))
    } else {
        let raw_ip = payload
            .host_ip
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ApiError::BadRequest("Host IP or hostname is required for external VPS targets".into()))?;
        if raw_ip.len() > 253 || raw_ip.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
            return Err(ApiError::BadRequest("Invalid host IP or hostname.".into()));
        }
        if let Ok(ip) = raw_ip.parse::<std::net::IpAddr>() {
            let is_private_or_special = match ip {
                std::net::IpAddr::V4(v4) => {
                    v4.is_loopback()
                        || v4.is_private()
                        || v4.is_link_local()
                        || v4.is_unspecified()
                        || v4.is_multicast()
                        || v4.is_broadcast()
                }
                std::net::IpAddr::V6(v6) => {
                    v6.is_loopback()
                        || v6.is_unspecified()
                        || v6.is_multicast()
                        || (v6.segments()[0] & 0xfe00) == 0xfc00
                        || (v6.segments()[0] & 0xffc0) == 0xfe80
                }
            };
            if is_private_or_special {
                return Err(ApiError::BadRequest(
                    "External target node host must be a publicly routable IP address or hostname.".into(),
                ));
            }
        } else {
            let host_lower = raw_ip.to_ascii_lowercase();
            if host_lower == "localhost"
                || host_lower.ends_with(".localhost")
                || host_lower.ends_with(".local")
                || host_lower.ends_with(".internal")
                || validate_fqdn(&host_lower).is_err()
            {
                return Err(ApiError::BadRequest(
                    "External target node host must be a valid public IP address or FQDN.".into(),
                ));
            }
        }
        let ntype = payload
            .node_type
            .as_deref()
            .filter(|t| *t == "vaultscope_vps" || *t == "external_vps")
            .unwrap_or("external_vps")
            .to_string();
        (ntype, raw_ip.to_string(), None)
    };

    let ssh_port = payload.ssh_port.unwrap_or(22).clamp(1, 65535);
    let ssh_user = payload
        .ssh_user
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("root")
        .to_string();

    // SSH private keys are not accepted: no code connects to the node, and storing a root key
    // we never use is pure risk. The field is ignored if a client still sends it.
    let _ = payload.ssh_private_key.as_deref();

    let node: OcdTargetNode = sqlx::query_as(
        r#"INSERT INTO ocd_target_nodes (
               customer_id, name, node_type, linked_service_id, host_ip, ssh_port, ssh_user,
               status
           )
           VALUES ($1, $2, $3, $4, $5, $6, $7, 'unverified')
           RETURNING *"#,
    )
    .bind(auth.0.sub)
    .bind(name)
    .bind(&node_type)
    .bind(linked_id)
    .bind(&host_ip)
    .bind(ssh_port)
    .bind(&ssh_user)
    .fetch_one(&state.db)
    .await?;

    Ok(Json(node))
}

#[utoipa::path(
    post,
    path = "/nodes/{id}/verify",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Target Node ID")),
    responses((status = 200, description = "Target VPS readiness verified", body = OcdTargetNode))
)]
pub(crate) async fn verify_target_node(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<OcdTargetNode>, ApiError> {
    let _node: OcdTargetNode =
        sqlx::query_as("SELECT * FROM ocd_target_nodes WHERE id = $1 AND customer_id = $2")
            .bind(id)
            .bind(auth.0.sub)
            .fetch_optional(&state.db)
            .await?
            .ok_or_else(|| ApiError::NotFound("Target VPS node not found".into()))?;
    // There is no agent or SSH check yet, so a node can't be verified. Say so instead of
    // marking it ready.
    Err(ApiError::BadRequest(
        "Automatic server checks aren't available yet. You can still export a portable bundle and run it on this server.".into(),
    ))
}

#[utoipa::path(
    delete,
    path = "/nodes/{id}",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Target Node ID")),
    responses((status = 200, description = "Target VPS node disconnected", body = OkResponse))
)]
pub(crate) async fn delete_target_node(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let res = sqlx::query("DELETE FROM ocd_target_nodes WHERE id = $1 AND customer_id = $2")
        .bind(id)
        .bind(auth.0.sub)
        .execute(&state.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::NotFound("Target VPS node not found".into()));
    }
    Ok(Json(json!({ "ok": true })))
}

async fn resolve_customer_ocd_compose_specs(
    db: &sqlx::PgPool,
    customer_id: Uuid,
    scope: &str,
    service_ids: &[Uuid],
    group_ids: &[Uuid],
) -> Result<(String, Vec<Service>, Vec<OcdComposeAppSpec>), ApiError> {
    let services: Vec<Service> = match scope {
        "app" => {
            if service_ids.is_empty() {
                return Err(ApiError::BadRequest("Select at least one OCD application to migrate".into()));
            }
            sqlx::query_as(
                "SELECT * FROM services WHERE customer_id = $1 AND id = ANY($2) AND status != 'terminated'::service_status",
            )
            .bind(customer_id)
            .bind(service_ids)
            .fetch_all(db)
            .await?
        }
        "group" => {
            if group_ids.is_empty() {
                return Err(ApiError::BadRequest("Select an OCD group to migrate".into()));
            }
            sqlx::query_as(
                "SELECT * FROM services WHERE customer_id = $1 AND ocd_group_id = ANY($2) AND status != 'terminated'::service_status",
            )
            .bind(customer_id)
            .bind(group_ids)
            .fetch_all(db)
            .await?
        }
        "stack" => {
            if !group_ids.is_empty() {
                sqlx::query_as(
                    "SELECT * FROM services WHERE customer_id = $1 AND (ocd_group_id = ANY($2) OR id = ANY($3)) AND status != 'terminated'::service_status",
                )
                .bind(customer_id)
                .bind(group_ids)
                .bind(service_ids)
                .fetch_all(db)
                .await?
            } else if !service_ids.is_empty() {
                sqlx::query_as(
                    "SELECT * FROM services WHERE customer_id = $1 AND id = ANY($2) AND status != 'terminated'::service_status",
                )
                .bind(customer_id)
                .bind(service_ids)
                .fetch_all(db)
                .await?
            } else {
                sqlx::query_as(
                    r#"SELECT s.* FROM services s
                       JOIN products p ON p.id = s.product_id
                       WHERE s.customer_id = $1
                         AND s.status != 'terminated'::service_status
                         AND (LOWER(p.category) IN ('odp', 'ocd') OR s.ocd_template_slug IS NOT NULL OR s.ocd_group_id IS NOT NULL)"#,
                )
                .bind(customer_id)
                .fetch_all(db)
                .await?
            }
        }
        _ => return Err(ApiError::BadRequest("Migration scope must be 'app', 'group', or 'stack'".into())),
    };
    // Apps or groups that aren't the caller's are simply not found (never an empty "success").
    if services.is_empty() && scope != "stack" {
        return Err(ApiError::NotFound("No matching apps found".into()));
    }

    let templates: Vec<OcdAppTemplate> =
        sqlx::query_as("SELECT * FROM ocd_app_templates").fetch_all(db).await?;
    let groups: Vec<OcdGroup> = sqlx::query_as(
        "SELECT * FROM ocd_groups WHERE customer_id = $1",
    )
    .bind(customer_id)
    .fetch_all(db)
    .await?;

    let mut specs = Vec::new();
    for (idx, srv) in services.iter().enumerate() {
        let slug_guess = srv
            .ocd_template_slug
            .as_deref()
            .or_else(|| srv.config.get("app_slug").and_then(|v| v.as_str()))
            .unwrap_or("nextcloud");
        let tpl = templates
            .iter()
            .find(|t| t.slug == slug_guess || srv.name.to_lowercase().contains(&t.slug))
            .or_else(|| templates.first());

        let grp = srv
            .ocd_group_id
            .and_then(|gid| groups.iter().find(|g| g.id == gid));
        let group_slug = grp.map(|g| g.slug.clone()).unwrap_or_else(|| "default-stack".to_string());
        let network_name = grp.map(|g| g.network_name.clone()).unwrap_or_else(|| "vs_ocd_default".to_string());

        let mut env_map = BTreeMap::new();
        if let Some(g) = grp {
            if let Some(obj) = g.shared_env.as_object() {
                for (k, v) in obj {
                    if let Some(s) = v.as_str() {
                        env_map.insert(k.clone(), s.to_string());
                    }
                }
            }
        }
        if let Some(tpl_ref) = tpl {
            if let Some(arr) = tpl_ref.env_schema.as_array() {
                for item in arr {
                    if let Some(k) = item.get("key").and_then(|v| v.as_str()) {
                        let def = item.get("default").and_then(|v| v.as_str()).unwrap_or("");
                        env_map.entry(k.to_string()).or_insert_with(|| def.to_string());
                    }
                }
            }
        }
        if let Some(custom_env) = srv.config.get("env").and_then(|v| v.as_object()) {
            for (k, v) in custom_env {
                if let Some(s) = v.as_str() {
                    env_map.insert(k.clone(), s.to_string());
                }
            }
        }

        let mut volumes = Vec::new();
        if let Some(tpl_ref) = tpl {
            if let Some(arr) = tpl_ref.volumes_schema.as_array() {
                for v in arr {
                    let vname = v.get("name").and_then(|x| x.as_str()).unwrap_or("app_data");
                    let vmount = v.get("mount").and_then(|x| x.as_str()).unwrap_or("/data");
                    volumes.push((format!("{}_{}", vname, &srv.id.to_string()[..6]), vmount.to_string()));
                }
            }
        }
        if volumes.is_empty() {
            volumes.push((format!("ocd_{}_data", &srv.id.to_string()[..8]), "/data".to_string()));
        }

        let internal_port = tpl.map(|t| t.default_port).unwrap_or(8080);
        let host_port = 18080 + (idx as i32);
        let container_name = sanitize_compose_identifier(
            if !srv.hostname.is_empty() {
                srv.hostname.split('.').next().unwrap_or(&srv.name)
            } else {
                &srv.name
            },
            &format!("ocd-{}", &srv.id.to_string()[..8]),
        );

        specs.push(OcdComposeAppSpec {
            service_id: srv.id.to_string(),
            container_name,
            app_slug: tpl.map(|t| t.slug.clone()).unwrap_or_else(|| "custom".to_string()),
            app_name: tpl.map(|t| t.name.clone()).unwrap_or_else(|| srv.name.clone()),
            image_repo: tpl.map(|t| t.image_repo.clone()).unwrap_or_else(|| "nginx".to_string()),
            image_tag: tpl.map(|t| t.default_tag.clone()).unwrap_or_else(|| "alpine".to_string()),
            internal_port,
            host_port,
            public_hostname: srv.hostname.clone(),
            group_slug,
            network_name,
            spdx_license: tpl.map(|t| t.spdx_license.clone()).unwrap_or_else(|| "MIT".to_string()),
            source_code_url: tpl.map(|t| t.source_code_url.clone()).unwrap_or_default(),
            cpu_limit: tpl.map(|t| t.min_cpu_cores.to_string()).unwrap_or_else(|| "1.0".to_string()),
            mem_limit: format!("{}M", tpl.map(|t| t.min_ram_mb).unwrap_or(1024)),
            env: env_map,
            volumes,
        });
    }

    let stack_name = match scope {
        "group" => groups
            .iter()
            .find(|g| group_ids.contains(&g.id))
            .map(|g| g.slug.clone())
            .unwrap_or_else(|| "ocd-group".to_string()),
        "app" => specs
            .first()
            .map(|s| s.container_name.clone())
            .unwrap_or_else(|| "ocd-app".to_string()),
        _ => "vaultscope-full-ocd-stack".to_string(),
    };

    Ok((stack_name, services, specs))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct StartMigrationPayload {
    /// "app" (single OCD instance), "group" (an entire OCD group), or "stack" (multiple groups / full stack)
    scope: String,
    #[serde(default)]
    service_ids: Vec<Uuid>,
    #[serde(default)]
    group_ids: Vec<Uuid>,
    /// "vaultscope_vps", "external_vps", "managed", or "export_bundle"
    destination_type: String,
    #[serde(default = "default_true")]
    include_volumes: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Serialize, ToSchema)]
pub struct StartMigrationResponse {
    pub migration: OcdMigration,
    #[schema(value_type = Object)]
    pub portable_bundle: PortableStackBundle,
}

#[utoipa::path(
    post,
    path = "/migrate",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    request_body = StartMigrationPayload,
    responses((status = 200, description = "OCD stack/group/app migration completed or bundle generated", body = StartMigrationResponse))
)]
pub(crate) async fn start_migration(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Json(payload): Json<StartMigrationPayload>,
) -> Result<Json<StartMigrationResponse>, ApiError> {
    let scope = payload.scope.trim().to_lowercase();
    let dest_type = payload.destination_type.trim().to_lowercase();
    if !matches!(
        dest_type.as_str(),
        "vaultscope_vps" | "external_vps" | "managed" | "export_bundle"
    ) {
        return Err(ApiError::BadRequest(
            "destination_type must be vaultscope_vps, external_vps, managed, or export_bundle".into(),
        ));
    }

    // Only the portable bundle export is real today: there is no SSH deployer, so a migration
    // to a VPS or back to managed hosting would only pretend to happen. Refuse it before
    // anything is created or changed.
    if dest_type != "export_bundle" {
        return Err(ApiError::BadRequest(
            "Direct migration to a server isn't available yet. Download the portable bundle instead and run its restore.sh on your server. Your apps here keep running until you cancel them.".into(),
        ));
    }

    let (stack_name, services, specs) = resolve_customer_ocd_compose_specs(
        &state.db,
        auth.0.sub,
        &scope,
        &payload.service_ids,
        &payload.group_ids,
    )
    .await?;
    if specs.is_empty() {
        return Err(ApiError::BadRequest(
            "Select at least one of your apps to export.".into(),
        ));
    }

    let bundle = match super::ocd_moves::files(&state, auth.0.sub, &stack_name, &services).await? {
        Some(files) => files,
        None => generate_portable_stack_bundle(&stack_name, &specs, payload.include_volumes),
    };
    let migration_logs = format!(
        "Generated a portable Docker Compose bundle for '{}' ({} app(s)). Nothing was copied or moved: download the bundle and run restore.sh on the target server.
",
        bundle.stack_name, bundle.apps_count
    );
    let resolved_service_ids: Vec<Uuid> = services.iter().map(|s| s.id).collect();
    let dest_node_id: Option<Uuid> = None;

    let bundle_json = serde_json::to_value(&bundle).unwrap_or_else(|_| json!({}));

    let migration: OcdMigration = sqlx::query_as(
        r#"INSERT INTO ocd_migrations (
               customer_id, scope, service_ids, group_ids, source_target, destination_type,
               destination_node_id, include_volumes, cutover_ingress, status, progress_pct,
               logs, bundle_manifest, completed_at
           )
           VALUES ($1, $2, $3, $4, 'managed', $5, $6, $7, $8, 'completed', 100, $9, $10, now())
           RETURNING *"#,
    )
    .bind(auth.0.sub)
    .bind(&scope)
    .bind(&resolved_service_ids)
    .bind(&payload.group_ids)
    .bind(&dest_type)
    .bind(dest_node_id)
    .bind(payload.include_volumes)
    .bind(false)
    .bind(&migration_logs)
    .bind(bundle_json)
    .fetch_one(&state.db)
    .await?;

    let detail = format!("Exported OCD {scope} '{}' ({} app(s)) as a portable bundle", bundle.stack_name, bundle.apps_count);
    by_customer(&state, &auth.0, "infrastructure", "ocd_bundle_exported", &bundle.stack_name, detail);

    Ok(Json(StartMigrationResponse {
        migration,
        portable_bundle: bundle,
    }))
}

#[utoipa::path(
    get,
    path = "/migrations",
    tag = "Storefront OCD",
    security(("bearer_auth" = [])),
    responses((status = 200, description = "Customer OCD migration history", body = Vec<OcdMigration>))
)]
pub(crate) async fn list_migrations(
    auth: AuthCustomer,
    State(state): State<AppState>,
) -> Result<Json<Vec<OcdMigration>>, ApiError> {
    if crate::auth::is_impersonated_session(&auth.0) {
        return Err(ApiError::Forbidden);
    }
    let migrations: Vec<OcdMigration> = sqlx::query_as(
        "SELECT * FROM ocd_migrations WHERE customer_id = $1 ORDER BY created_at DESC LIMIT 25",
    )
    .bind(auth.0.sub)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(migrations))
}

#[utoipa::path(
    get,
    path = "/migrations/{id}",
    tag = "Storefront OCD",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Migration ID")),
    responses((status = 200, description = "Migration status & portable bundle", body = OcdMigration))
)]
pub(crate) async fn get_migration(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<OcdMigration>, ApiError> {
    if crate::auth::is_impersonated_session(&auth.0) {
        return Err(ApiError::Forbidden);
    }
    let mig: OcdMigration = sqlx::query_as(
        "SELECT * FROM ocd_migrations WHERE id = $1 AND customer_id = $2",
    )
    .bind(id)
    .bind(auth.0.sub)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::NotFound("Migration not found".into()))?;
    Ok(Json(mig))
}

#[derive(Deserialize, Default, IntoParams)]
pub(crate) struct ExportQueryParams {
    scope: Option<String>, // "app" | "group" | "stack"
    service_id: Option<Uuid>,
    group_id: Option<Uuid>,
}

#[utoipa::path(
    get,
    path = "/export",
    tag = "Storefront OCD",
    security(("bearer_auth" = [])),
    params(ExportQueryParams),
    responses((status = 200, description = "Portable Docker Compose v2 stack bundle", body = Value))
)]
pub(crate) async fn export_portable_bundle(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Query(params): Query<ExportQueryParams>,
) -> Result<Json<PortableStackBundle>, ApiError> {
    let scope = params.scope.as_deref().unwrap_or("stack");
    let sids = params.service_id.into_iter().collect::<Vec<_>>();
    let gids = params.group_id.into_iter().collect::<Vec<_>>();

    let (stack_name, services, specs) =
        resolve_customer_ocd_compose_specs(&state.db, auth.0.sub, scope, &sids, &gids).await?;
    let bundle = match super::ocd_moves::files(&state, auth.0.sub, &stack_name, &services).await? {
        Some(files) => files,
        None => generate_portable_stack_bundle(&stack_name, &specs, true),
    };
    Ok(Json(bundle))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct AssignGroupPayload {
    group_id: Option<Uuid>,
}

#[utoipa::path(
    post,
    path = "/instances/{id}/assign-group",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = AssignGroupPayload,
    responses((status = 200, description = "OCD instance group assignment updated", body = Service))
)]
pub(crate) async fn assign_service_group(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<AssignGroupPayload>,
) -> Result<Json<Service>, ApiError> {
    if let Some(gid) = payload.group_id {
        let exists: Option<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM ocd_groups WHERE id = $1 AND customer_id = $2",
        )
        .bind(gid)
        .bind(auth.0.sub)
        .fetch_optional(&state.db)
        .await?;
        if exists.is_none() {
            return Err(ApiError::NotFound("Target OCD group not found".into()));
        }
    }

    let srv: Service = sqlx::query_as(
        r#"UPDATE services
           SET ocd_group_id = $1,
               updated_at = now()
           WHERE id = $2
             AND customer_id = $3
             AND status != 'terminated'::service_status
             AND (
                 (services.ocd_template_slug IS NOT NULL AND services.ocd_target_node_id IS NOT NULL)
                 OR EXISTS (
                     SELECT 1 FROM products p
                     WHERE p.id = services.product_id
                       AND (p.provider = 'ocd_engine' OR LOWER(p.category) IN ('odp', 'ocd'))
                 )
             )
           RETURNING *"#,
    )
    .bind(payload.group_id)
    .bind(id)
    .bind(auth.0.sub)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::NotFound("OCD service not found".into()))?;

    Ok(Json(crate::reliablesite_catalog::sanitize_service_for_storefront(srv)))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct UpdateInstanceEnvPayload {
    env: BTreeMap<String, String>,
    ocd_template_slug: Option<String>,
    custom_compose_yaml: Option<String>,
}

#[utoipa::path(
    put,
    path = "/instances/{id}/env",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = UpdateInstanceEnvPayload,
    responses((status = 200, description = "OCD instance environment variables updated", body = Service))
)]
pub(crate) async fn update_instance_env(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<UpdateInstanceEnvPayload>,
) -> Result<Json<Service>, ApiError> {
    if payload.env.len() > 64 {
        return Err(ApiError::BadRequest(
            "Maximum of 64 environment variables per container allowed.".into(),
        ));
    }

    let (existing, product) = require_running_ocd_service(&state.db, id, auth.0.sub).await?;

    let is_byo_vps = existing.ocd_target_node_id.is_some() && product.provider != "ocd_engine";

    let normalized_requested_slug = match payload.ocd_template_slug.as_deref() {
        Some(raw) => {
            let clean = raw.trim().to_ascii_lowercase();
            if clean.is_empty() {
                return Err(ApiError::BadRequest("ocd_template_slug cannot be empty".into()));
            }
            Some(clean)
        }
        None => None,
    };

    let mut partner_locked_egg_uuid: Option<String> = None;
    if let Some(pid) = existing.partner_id {
        let partner_lock: Option<(Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT ocd_template_slug, ocd_egg_uuid FROM partners WHERE id = $1",
        )
        .bind(pid)
        .fetch_optional(&state.db)
        .await?;

        if let Some((locked_slug, locked_egg)) = partner_lock {
            if let Some(ref locked) = locked_slug {
                let locked_lower = locked.trim().to_ascii_lowercase();
                if !locked_lower.is_empty() {
                    if payload.custom_compose_yaml.is_some() {
                        return Err(ApiError::BadRequest(
                            "Custom compose YAML is not permitted for partner-locked container plans.".into(),
                        ));
                    }
                    if let Some(ref req_slug) = normalized_requested_slug {
                        if req_slug != &locked_lower {
                            return Err(ApiError::BadRequest(
                                "This partner campaign is locked to its assigned OCD application.".into(),
                            ));
                        }
                    }
                }
            }
            if let Some(egg) = locked_egg {
                let egg_trimmed = egg.trim().to_ascii_lowercase();
                if !egg_trimmed.is_empty() {
                    if payload.custom_compose_yaml.is_some() {
                        return Err(ApiError::BadRequest(
                            "Custom compose YAML is not permitted for partner-locked container plans.".into(),
                        ));
                    }
                    partner_locked_egg_uuid = Some(egg_trimmed);
                }
            }
        }
    }

    if payload.custom_compose_yaml.is_some() && !is_byo_vps {
        return Err(ApiError::BadRequest(
            "Custom docker-compose.yml requires a BYO VPS target node.".into(),
        ));
    }
    if let Some(ref yml) = payload.custom_compose_yaml {
        if yml.len() > 256_000 {
            return Err(ApiError::BadRequest(
                "custom_compose_yaml exceeds 256 KB maximum size.".into(),
            ));
        }
    }

    let effective_slug = normalized_requested_slug
        .clone()
        .or_else(|| existing.ocd_template_slug.as_deref().map(|s| s.trim().to_ascii_lowercase()));

    if normalized_requested_slug.as_deref() == Some("custom-compose") && !is_byo_vps {
        return Err(ApiError::BadRequest(
            "Custom compose stacks are only permitted on BYO VPS nodes.".into(),
        ));
    }

    let current_slug = existing.ocd_template_slug.as_deref().map(|s| s.trim().to_ascii_lowercase());
    let switching_app = normalized_requested_slug.is_some() && normalized_requested_slug != current_slug;

    let active_template: Option<OcdAppTemplate> = match effective_slug.as_deref() {
        Some(slug) if slug != "custom-compose" => {
            let tpl: Option<OcdAppTemplate> =
                sqlx::query_as("SELECT * FROM ocd_app_templates WHERE slug = $1")
                    .bind(slug)
                    .fetch_optional(&state.db)
                    .await?;
            let Some(t) = tpl else {
                return Err(ApiError::BadRequest(
                    "Unknown OCD application template slug.".into(),
                ));
            };
            if let Some(ref required_egg) = partner_locked_egg_uuid {
                let tpl_egg = t
                    .compose_template
                    .get("pelican_egg_uuid")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_ascii_lowercase())
                    .unwrap_or_default();
                if tpl_egg != *required_egg {
                    return Err(ApiError::BadRequest(
                        "This partner campaign is locked to its assigned OCD application.".into(),
                    ));
                }
            }
            if !is_byo_vps && !t.allow_managed_commercial {
                return Err(ApiError::BadRequest(format!(
                    "Application '{}' is not licensed for managed commercial cloud hosting.",
                    t.name
                )));
            }
            if !is_byo_vps {
                if let Some(reason) = managed_unavailable_reason(&t) {
                    return Err(ApiError::BadRequest(format!(
                        "{} isn't available on managed hosting right now: {}",
                        t.name, reason
                    )));
                }
                if !is_managed_deployable(&t) {
                    return Err(ApiError::BadRequest(format!(
                        "Application '{}' is not deployable on managed hosting yet.",
                        t.name
                    )));
                }
            }
            if switching_app && slug == crate::routes::storefront::orders::NODVARD_DECK_SLUG {
                let existing_nodvard: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM services
                     WHERE customer_id = $1
                       AND id != $2
                       AND ocd_template_slug = $3
                       AND status != 'terminated'::service_status",
                )
                .bind(auth.0.sub)
                .bind(existing.id)
                .bind(crate::routes::storefront::orders::NODVARD_DECK_SLUG)
                .fetch_one(&state.db)
                .await?;
                if existing_nodvard > 0 {
                    return Err(ApiError::BadRequest(
                        "Only one active Nodvard Deck instance is allowed per customer account.".into(),
                    ));
                }
            }
            check_product_specs_meet_ocd_template(&product, &t)?;
            Some(t)
        }
        _ => None,
    };

    // Game servers keep the game they were ordered with (its ports, disk and EULA were set up
    // for it), and an app can't be turned into a game: both need a new order.
    if switching_app
        && (is_game_product(&product) || active_template.as_ref().is_some_and(is_game_template))
    {
        return Err(ApiError::BadRequest(
            "A game server can't be switched to another game or app here. Order a new server for it.".into(),
        ));
    }

    let mut allowed_schema_keys: HashSet<String> = HashSet::new();
    if let Some(ref tpl) = active_template {
        if let Some(arr) = tpl.env_schema.as_array() {
            for item in arr {
                if let Some(k) = item
                    .get("key")
                    .or_else(|| item.get("env_variable"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    allowed_schema_keys.insert(k.to_string());
                }
            }
        }
    }

    // Load Pelican info + egg variables ahead of persistence if linked so we can allow legitimate Egg editable vars too
    let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
    let mut live_pelican_info = None;
    let mut live_egg_raw: Option<Value> = None;
    if engine.is_live_pelican() {
        if let Some(pelican_id) = engine.parse_pelican_server_id(&existing.provider_resource_id) {
            let srv_info = engine.get_server(pelican_id).await.map_err(|e| {
                tracing::error!("Failed to load Pelican server {} for {}: {}", pelican_id, id, e);
                ApiError::Internal("Failed to load compute container state".into())
            })?;
            if let Ok(egg_raw) = engine.get_egg_raw_with_variables(srv_info.egg).await {
                if let Some(vars) = egg_raw
                    .get("relationships")
                    .and_then(|r| r.get("variables"))
                    .and_then(|v| v.get("data"))
                    .and_then(|d| d.as_array())
                {
                    for v in vars {
                        if let Some(attr) = v.get("attributes") {
                            let editable = attr
                                .get("user_editable")
                                .and_then(|b| b.as_bool())
                                .unwrap_or(true);
                            if editable {
                                if let Some(k) = attr.get("env_variable").and_then(|s| s.as_str()) {
                                    allowed_schema_keys.insert(k.to_string());
                                }
                            }
                        }
                    }
                }
                live_egg_raw = Some(egg_raw);
            }
            live_pelican_info = Some((pelican_id, srv_info));
        }
    }

    let mut sanitized_env: BTreeMap<String, String> = BTreeMap::new();
    for (raw_k, raw_v) in &payload.env {
        let key = raw_k.trim();
        if is_disallowed_ocd_env_key(key) {
            return Err(ApiError::BadRequest(format!(
                "Environment variable '{}' is reserved or invalid.",
                key
            )));
        }
        if raw_v.len() > 8192 {
            return Err(ApiError::BadRequest(format!(
                "Value for environment variable '{}' exceeds 8192 characters.",
                key
            )));
        }
        if effective_slug.as_deref() != Some("custom-compose")
            && !allowed_schema_keys.is_empty()
            && !allowed_schema_keys.contains(key)
        {
            return Err(ApiError::BadRequest(format!(
                "Environment variable '{}' is not defined in the selected application template schema.",
                key
            )));
        }
        sanitized_env.insert(key.to_string(), raw_v.clone());
    }

    // Apply to Pelican first (`PATCH /api/application/servers/{server}/startup`) and save only
    // once the panel accepted the change, so our record never claims settings the server
    // doesn't have.
    if let Some((pelican_id, srv_info)) = live_pelican_info {
        let vars = live_egg_raw
            .as_ref()
            .map(vaultscope_connectors::egg_env::egg_variables)
            .unwrap_or_default();
        let mut merged_env: BTreeMap<String, String> = vars
            .iter()
            .map(|v| (v.env_variable.clone(), v.default_value.clone()))
            .collect();
        if let Some(existing_container_env) = srv_info
            .container
            .get("environment")
            .and_then(|e| e.as_object())
        {
            for (k, v) in existing_container_env {
                if let Some(s) = v.as_str() {
                    merged_env.insert(k.clone(), s.to_string());
                }
            }
        }
        let slug_after = normalized_requested_slug
            .clone()
            .or_else(|| existing.ocd_template_slug.clone());
        if let Some(clean_slug) = slug_after.as_deref().map(str::trim) {
            if !clean_slug.is_empty() && clean_slug != "custom" {
                merged_env.insert("OCD_APP_SLUG".to_string(), clean_slug.to_string());
            }
        }
        // Our Application key bypasses the egg's "users can edit" flag, so enforce it here:
        // a locked variable may be re-sent unchanged (the editor saves every row) but not changed.
        for (k, v) in &sanitized_env {
            if let Some(var) = vars.iter().find(|var| &var.env_variable == k) {
                if !var.user_editable && merged_env.get(k) != Some(v) {
                    return Err(ApiError::BadRequest(format!(
                        "{} ({}) can't be changed for this app.",
                        var.name, var.env_variable
                    )));
                }
            }
            merged_env.insert(k.clone(), v.clone());
        }

        if !vars.is_empty() {
            let as_map: serde_json::Map<String, Value> = merged_env
                .iter()
                .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                .collect();
            vaultscope_connectors::egg_env::validate_egg_environment(&vars, &as_map)
                .map_err(ApiError::BadRequest)?;
        }

        engine
            .update_server_startup(
                pelican_id,
                None,
                &merged_env,
                srv_info.egg,
                None,
            )
            .await
            .map_err(|e| {
                tracing::error!("Pelican environment update failed for {}: {}", id, e);
                ApiError::Internal("Failed to apply container environment changes".into())
            })?;
    }

    // A stored setting that can't be sent any more, because the app's form lost it, stays: the
    // container keeps it as well. One that can be sent and is missing was taken out on purpose.
    if !switching_app && effective_slug.as_deref() != Some("custom-compose") && !allowed_schema_keys.is_empty() {
        for (key, value) in existing.config.get("env").and_then(Value::as_object).into_iter().flatten() {
            if let (Some(value), false) = (value.as_str(), allowed_schema_keys.contains(key)) {
                sanitized_env.entry(key.clone()).or_insert_with(|| value.to_string());
            }
        }
    }

    let mut cfg = existing.config.clone();
    if !cfg.is_object() {
        cfg = json!({});
    }
    if let Some(obj) = cfg.as_object_mut() {
        obj.insert(
            "env".to_string(),
            serde_json::to_value(&sanitized_env).unwrap_or_else(|_| json!({})),
        );
        if let Some(ref slug) = normalized_requested_slug {
            obj.insert("app_slug".to_string(), Value::String(slug.clone()));
        }
        if let Some(ref yml) = payload.custom_compose_yaml {
            obj.insert("custom_compose_yaml".to_string(), Value::String(yml.clone()));
        }
    }

    let updated: Service = sqlx::query_as(
        r#"UPDATE services
           SET config = $1,
               ocd_template_slug = COALESCE($2, ocd_template_slug),
               updated_at = now()
           WHERE id = $3 AND customer_id = $4
           RETURNING *"#,
    )
    .bind(cfg)
    .bind(normalized_requested_slug.as_deref())
    .bind(id)
    .bind(auth.0.sub)
    .fetch_one(&state.db)
    .await?;
    by_customer(&state, &auth.0, "services", "settings_changed", id, format!("Changed the settings of \"{}\"", updated.name));

    Ok(Json(crate::reliablesite_catalog::sanitize_service_for_storefront(updated)))
}

#[utoipa::path(
    get,
    path = "/instances/{id}/logs",
    tag = "Storefront OCD",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses((status = 200, description = "Container runtime logs", body = Value))
)]
pub(crate) async fn get_instance_logs(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let (srv, _) = require_running_ocd_service(&state.db, id, auth.0.sub).await?;

    let container = if !srv.provider_resource_id.is_empty() {
        srv.provider_resource_id.clone()
    } else {
        format!("ocd-{}", &srv.id.to_string()[..8])
    };

    let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
    if engine.is_live_pelican() {
        if let Some(pid) = engine.parse_pelican_server_id(&srv.provider_resource_id) {
            if let Ok(lines) = engine.fetch_wings_server_logs(pid).await {
                if !lines.is_empty() {
                    return Ok(Json(json!({
                        "service_id": srv.id,
                        "container_id": container,
                        "logs": lines.join("\n"),
                        "source": "pelican_wings"
                    })));
                }
            }
        }
    }

    // Debug builds without a panel (local work) show sample lines, marked as such. Release
    // builds don't contain this, so production never invents output.
    #[cfg(debug_assertions)]
    if !engine.is_live_pelican() {
        let port = srv.ip.rsplit_once(':').and_then(|(_, p)| p.parse::<u16>().ok());
        return Ok(Json(json!({
            "service_id": srv.id,
            "container_id": container,
            "logs": crate::sample_logs::sample_logs(srv.ocd_template_slug.as_deref(), &srv.name, port, chrono::Utc::now()),
            "source": "sample",
        })));
    }

    // No output from Wings: say so instead of inventing healthy-looking lines.
    Ok(Json(json!({
        "service_id": srv.id,
        "container_id": container,
        "logs": "",
        "source": "unavailable",
    })))
}

#[utoipa::path(
    get,
    path = "/instances/{id}/pelican",
    tag = "Storefront OCD",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses((status = 200, description = "Pelican Panel server details, SSO/panel URL, and allocation info", body = Value))
)]
pub(crate) async fn get_pelican_server_info(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let srv: Service = sqlx::query_as(
        "SELECT * FROM services WHERE id = $1 AND customer_id = $2",
    )
    .bind(id)
    .bind(auth.0.sub)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::NotFound("OCD service not found".into()))?;

    let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
    let pelican_server_id = engine.parse_pelican_server_id(&srv.provider_resource_id);
    let pelican_ident = engine
        .parse_pelican_identifier(&srv.provider_resource_id)
        .map(str::to_string)
        .or_else(|| {
            srv.config
                .get("raw_response")
                .and_then(|r| r.get("pelican_identifier"))
                .and_then(|v| v.as_str())
                .map(str::to_string)
        });

    let panel_url = match pelican_ident.as_deref() {
        _ if engine.pelican_url.is_empty() => String::new(),
        Some(ident) if !ident.is_empty() => format!("{}/server/{}", engine.pelican_url, ident),
        _ => engine.pelican_url.clone(),
    };

    let mut live_server: Option<Value> = None;
    let mut wings_state: Option<String> = None;
    let mut egg_variables: Option<Vec<Value>> = None;
    if engine.is_live_pelican() {
        if let Some(pid) = pelican_server_id {
            if let Ok(p_srv) = engine.get_server(pid).await {
                // The settings this app actually reads. Anything else saved in the env editor
                // never reaches the container. Secret values are not echoed back.
                if let Ok(raw) = engine.get_egg_raw_with_variables(p_srv.egg).await {
                    let applied = p_srv.container.get("environment").and_then(|e| e.as_object());
                    egg_variables = Some(
                        vaultscope_connectors::egg_env::egg_variables(&raw)
                            .into_iter()
                            .filter(|v| v.user_viewable)
                            .map(|v| {
                                let secret = vaultscope_connectors::egg_env::is_secret_variable(&v.env_variable);
                                let current = applied
                                    .and_then(|m| m.get(&v.env_variable))
                                    .and_then(|x| x.as_str())
                                    .unwrap_or("");
                                json!({
                                    "env_variable": v.env_variable,
                                    "name": v.name,
                                    "description": v.description,
                                    "editable": v.user_editable,
                                    "rules": v.rules,
                                    "secret": secret,
                                    "value": if secret { Value::Null } else { Value::String(current.to_string()) },
                                    "value_set": !current.is_empty(),
                                })
                            })
                            .collect(),
                    );
                }
                live_server = Some(json!({
                    "identifier": p_srv.identifier,
                    "name": p_srv.name,
                    "suspended": p_srv.suspended,
                    "status": p_srv.status,
                    "limits": p_srv.limits,
                    "feature_limits": p_srv.feature_limits,
                    "updated_at": p_srv.updated_at,
                }));
            }
            if let Ok(st) = engine.get_wings_server_state(pid).await {
                wings_state = Some(st);
            }
        }
    }

    Ok(Json(json!({
        "service_id": srv.id,
        "pelican_url": engine.pelican_url,
        "panel_url": panel_url,
        "pelican_configured": engine.is_live_pelican(),
        "pelican_server_id": pelican_server_id,
        "pelican_identifier": pelican_ident,
        "live_server": live_server,
        "wings_state": wings_state,
        "egg_variables": egg_variables,
    })))
}

#[utoipa::path(
    post,
    path = "/instances/{id}/reinstall",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses((status = 200, description = "Trigger container reinstall on Pelican Panel (`POST /api/application/servers/{server}/reinstall`)", body = Value))
)]
pub(crate) async fn reinstall_pelican_instance(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let (srv, _) = require_running_ocd_service(&state.db, id, auth.0.sub).await?;

    let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
    let pid = engine
        .is_live_pelican()
        .then(|| engine.parse_pelican_server_id(&srv.provider_resource_id))
        .flatten()
        .ok_or_else(|| ApiError::BadRequest("This app isn't on the managed cluster, so it can't be reinstalled here.".into()))?;

    // Pelican leaves a server stopped after a reinstall. If the app was running, start it
    // again once the reinstall has finished, so "Reinstall" doesn't silently take it offline.
    let was_running = engine.get_wings_server_state(pid).await.map(|s| s == "running").unwrap_or(false);
    engine.reinstall_server(pid).await.map_err(|e| {
        tracing::error!("Pelican reinstall failed for {}: {}", id, e);
        ApiError::Internal("Failed to queue container reinstall".into())
    })?;
    if was_running {
        spawn_start_when_done(state.clone(), pid, id);
    }
    by_customer(&state, &auth.0, "services", "service_reinstalled", id, format!("Reinstalled \"{}\"", srv.name));

    Ok(Json(json!({
        "ok": true,
        "message": if was_running {
            "Reinstall started. The app starts again automatically when it finishes."
        } else {
            "Reinstall started."
        }
    })))
}

/// Pelican leaves a server stopped after a reinstall or a restored backup: wait until that is
/// done (up to 20 minutes), then start it.
pub(crate) fn spawn_start_when_done(st: AppState, pid: i64, id: Uuid) {
    tokio::spawn(async move {
        let engine = st.config.ocd_engine_connector(Some(&st.db)).await;
        let started = std::time::Instant::now();
        let mut seen_installing = false;
        while started.elapsed() < std::time::Duration::from_secs(20 * 60) {
            tokio::time::sleep(std::time::Duration::from_secs(8)).await;
            let status = match engine.get_server(pid).await {
                Ok(s) => s.status.as_ref().and_then(|v| v.as_str()).map(str::to_string),
                Err(_) => return,
            };
            match status.as_deref() {
                Some("installing") | Some("reinstalling") | Some("restoring_backup") => seen_installing = true,
                None if seen_installing || started.elapsed() > std::time::Duration::from_secs(60) => {
                    if let Err(e) = engine.wings_power_action(pid, "start").await {
                        tracing::warn!("Start after reinstall or restore failed for {}: {}", id, e);
                    } else {
                        crate::service_stream::follow(st.db.clone(), engine.clone(), pid, id, "start");
                    }
                    return;
                }
                None => {}
                Some(other) => {
                    tracing::warn!("Reinstall or restore of {} ended in state {}", id, other);
                    return;
                }
            }
        }
    });
}

/// Everything needed to read or change an instance's version.
pub(super) struct VersionContext {
    pid: i64,
    pub(super) server: vaultscope_connectors::ocd_engine::PelicanServerAttributes,
    pub(super) env: BTreeMap<String, String>,
    pub(super) version: crate::ocd_versions::InstanceVersion,
    /// The image the catalog has chosen for this game.
    game_image: Option<String>,
}

pub(super) async fn load_version_context(
    state: &AppState,
    srv: &Service,
) -> Result<VersionContext, ApiError> {
    let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
    let pid = engine
        .is_live_pelican()
        .then(|| engine.parse_pelican_server_id(&srv.provider_resource_id))
        .flatten()
        .ok_or_else(|| ApiError::BadRequest("This app isn't on the managed cluster.".into()))?;
    let server = engine.get_server(pid).await.map_err(|e| {
        tracing::warn!("Pelican server lookup failed for {}: {}", srv.id, e);
        ApiError::Internal("Couldn't reach the app's server. Try again in a minute.".into())
    })?;
    let env: BTreeMap<String, String> = server
        .container
        .get("environment")
        .and_then(|e| e.as_object())
        .map(|m| m.iter().filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string()))).collect())
        .unwrap_or_default();
    let slug = srv
        .ocd_template_slug
        .clone()
        .or_else(|| env.get("OCD_APP_SLUG").cloned())
        .unwrap_or_default();
    let template: Option<OcdAppTemplate> = sqlx::query_as("SELECT * FROM ocd_app_templates WHERE slug = $1")
        .bind(&slug)
        .fetch_optional(&state.db)
        .await?;
    let eggs = crate::ocd_versions::cached_eggs(state).await;
    let releases = crate::ocd_versions::latest_releases(&state.db).await;
    let builds = crate::ocd_images::known(&state.db).await;
    let wanted = template.as_ref().and_then(crate::ocd_versions::version_file);
    let file = async {
        match &wanted {
            Some(path) => engine.wings_read_small_file(pid, path).await.ok().flatten(),
            None => None,
        }
    };
    let (file, usage) = tokio::join!(file, engine.server_usage(pid));
    let (usage, _) = usage.map_err(|e| {
        tracing::warn!("Wings lookup failed for {}: {}", srv.id, e);
        ApiError::Internal("Couldn't reach the app's server. Try again in a minute.".into())
    })?;
    let started = (usage.state != "offline").then(|| chrono::Utc::now() - chrono::Duration::seconds(usage.uptime_seconds));
    let image = server.container.get("image").and_then(|v| v.as_str()).map(str::to_string);
    let version = crate::ocd_versions::instance_version(
        &crate::ocd_versions::Instance {
            template: template.as_ref(),
            egg: crate::ocd_versions::egg_by_id(&eggs, server.egg),
            catalog_egg: template.as_ref().and_then(|t| crate::ocd_versions::egg_for_template(&eggs, t)),
            image: image.as_deref(),
            env: Some(&env),
            started,
            file: file.as_deref(),
        },
        &releases,
        &builds,
    );
    let game_image = template.as_ref().and_then(|t| t.compose_template.pointer("/game/docker_image")?.as_str().map(str::to_string));
    Ok(VersionContext { pid, server, env, version, game_image })
}

/// The app version this instance runs and whether a newer one can be installed.
#[utoipa::path(
    get,
    path = "/instances/{id}/version",
    tag = "Storefront OCD",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses((status = 200, description = "Deployed and latest version", body = crate::ocd_versions::InstanceVersion))
)]
pub(crate) async fn get_instance_version(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<crate::ocd_versions::InstanceVersion>, ApiError> {
    let srv: Service = sqlx::query_as("SELECT * FROM services WHERE id = $1 AND customer_id = $2")
        .bind(id)
        .bind(auth.0.sub)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("OCD service not found".into()))?;
    let ctx = load_version_context(&state, &srv).await?;
    Ok(Json(ctx.version))
}

/// Installs an app or game server once more, at this version. Its data stays.
pub(super) async fn reinstall_at(engine: &vaultscope_connectors::ocd_engine::OcdEngine, ctx: &VersionContext, to: &str) -> Result<(), ApiError> {
    let failed = |e| {
        tracing::error!("Version update failed for server {}: {e}", ctx.pid);
        ApiError::Internal("Failed to start the update".into())
    };
    let mut env = ctx.env.clone();
    // A game's install script looks up the newest version itself.
    if ctx.version.kind == "release" {
        if !vaultscope_connectors::egg_env::is_valid_app_version(to) {
            return Err(ApiError::Internal("The latest version isn't known yet. Try again later.".into()));
        }
        env.insert("APP_VERSION".into(), to.to_string());
    }
    // A newer Minecraft may need the newer Java that the catalog has chosen for it.
    engine.update_server_startup(ctx.pid, None, &env, ctx.server.egg, ctx.game_image.as_deref()).await.map_err(failed)?;
    engine.reinstall_server(ctx.pid).await.map_err(failed)
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct UpdateInstancePayload {
    /// Must be `true`: the customer confirmed the update risks (downtime, possible data loss)
    /// and the need for a backup.
    #[serde(default)]
    accept_risks: bool,
}

/// Updates an instance to the latest version. Release apps are reinstalled at the new release
/// (files in `data/` and `public/` stay); runtimes switch to the newest image and restart.
#[utoipa::path(
    post,
    path = "/instances/{id}/update",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = UpdateInstancePayload,
    responses((status = 200, description = "Update started", body = Value))
)]
pub(crate) async fn update_instance_version(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<UpdateInstancePayload>,
) -> Result<Json<Value>, ApiError> {
    if !payload.accept_risks {
        return Err(ApiError::BadRequest(
            "Please confirm that you understand the update risks and have considered a backup.".into(),
        ));
    }
    let (srv, _) = require_running_ocd_service(&state.db, id, auth.0.sub).await?;
    if super::ocd_updates::under_way(&state, srv.id).await? {
        return Err(ApiError::BadRequest("An automatic update is under way. Wait until it is done.".into()));
    }
    let ctx = load_version_context(&state, &srv).await?;
    if ctx.server.status.as_ref().and_then(|v| v.as_str()).is_some() {
        return Err(ApiError::BadRequest("The app is being installed right now. Try again when it's done.".into()));
    }
    let v = &ctx.version;
    if !v.update_available {
        return Err(ApiError::BadRequest(match &v.note {
            Some(note) => note.clone(),
            None => "This app is already on the latest version.".into(),
        }));
    }
    let (from, to) = (v.deployed.clone().unwrap_or_else(|| "unknown".into()), v.latest.clone().unwrap_or_default());
    let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
    let was_running = engine.get_wings_server_state(ctx.pid).await.map(|s| s == "running").unwrap_or(false);

    let failed = |step: &'static str| {
        move |e: vaultscope_connectors::ConnectorError| {
            tracing::error!("Version update ({step}) failed for {id}: {e}");
            ApiError::Internal("Failed to start the update".into())
        }
    };
    let message = match v.update_by {
        Some(UpdateBy::Reinstall) => {
            reinstall_at(&engine, &ctx, &to).await?;
            if was_running {
                spawn_start_when_done(state.clone(), ctx.pid, id);
            }
            format!("Updating from {from} to {to}. The app is offline until the update finishes, usually a few minutes.")
        }
        Some(UpdateBy::Image) => {
            let image = v.latest_image.clone().ok_or_else(|| ApiError::Internal("No newer image found".into()))?;
            engine.update_server_startup(ctx.pid, None, &ctx.env, ctx.server.egg, Some(&image)).await.map_err(failed("image"))?;
            if was_running {
                engine.wings_power_action(ctx.pid, "restart").await.map_err(|e| {
                    tracing::error!("Restart after image update failed for {}: {}", id, e);
                    ApiError::Internal("The new version is set, but the restart failed. Start the app to use it.".into())
                })?;
                crate::service_stream::follow(state.db.clone(), engine.clone(), ctx.pid, id, "restart");
                format!("Switched from {from} to {to}. The app is restarting.")
            } else {
                format!("Switched from {from} to {to}. Start the app to use it.")
            }
        }
        // Every start loads the newest build.
        Some(UpdateBy::Restart) => {
            engine.wings_power_action(ctx.pid, "restart").await.map_err(failed("restart"))?;
            crate::service_stream::follow(state.db.clone(), engine.clone(), ctx.pid, id, "restart");
            format!("Updating from {from} to {to}. The app is restarting.")
        }
        None => return Err(ApiError::BadRequest(v.note.clone().unwrap_or_else(|| "This app can't be updated in place.".into()))),
    };

    let detail = format!("Update of {} from {} to {} started (risks accepted)", srv.hostname, from, to);
    by_customer(&state, &auth.0, "ocd", "app_version_update", srv.id, detail);

    Ok(Json(json!({ "ok": true, "from": from, "to": to, "message": message })))
}

#[utoipa::path(
    get,
    path = "/instances/{id}/databases",
    tag = "Storefront OCD",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses((status = 200, description = "List Pelican server databases (`GET /api/application/servers/{server}/databases`)", body = Value))
)]
pub(crate) async fn list_instance_databases(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let srv: Service = sqlx::query_as(
        "SELECT * FROM services WHERE id = $1 AND customer_id = $2",
    )
    .bind(id)
    .bind(auth.0.sub)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::NotFound("OCD service not found".into()))?;

    let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
    if engine.is_live_pelican() {
        if let Some(pid) = engine.parse_pelican_server_id(&srv.provider_resource_id) {
            let dbs = engine.list_server_databases(pid).await.unwrap_or_default();
            // Never pass the host's admin username to customers: only what they need to connect.
            let hosts: Vec<Value> = engine
                .list_database_hosts()
                .await
                .unwrap_or_default()
                .into_iter()
                .map(|h| json!({ "id": h.id, "name": h.name, "host": h.host, "port": h.port }))
                .collect();
            return Ok(Json(json!({
                "pelican_live": true,
                "databases": dbs,
                "hosts": hosts,
            })));
        }
    }

    let local_dbs = srv
        .config
        .get("pelican_databases")
        .cloned()
        .unwrap_or_else(|| json!([]));
    Ok(Json(json!({
        "pelican_live": engine.is_live_pelican(),
        "databases": local_dbs,
        "hosts": [{ "id": 1, "name": "ocd-db-fra1.vaultscope.de", "host": "127.0.0.1", "port": 3306 }],
    })))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct CreateInstanceDatabasePayload {
    database: String,
    #[serde(default)]
    remote: Option<String>,
    #[serde(default)]
    host: Option<i64>,
}

#[utoipa::path(
    post,
    path = "/instances/{id}/databases",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = CreateInstanceDatabasePayload,
    responses((status = 200, description = "Create Pelican server database (`POST /api/application/servers/{server}/databases`)", body = Value))
)]
pub(crate) async fn create_instance_database(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<CreateInstanceDatabasePayload>,
) -> Result<Json<Value>, ApiError> {
    let (srv, _) = require_running_ocd_service(&state.db, id, auth.0.sub).await?;

    let db_name: String = payload
        .database
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .take(48)
        .collect();
    if db_name.is_empty() {
        return Err(ApiError::BadRequest(
            "Database name must contain 1..48 alphanumeric or underscore characters".into(),
        ));
    }
    let remote = payload.remote.as_deref().map(str::trim).unwrap_or("%");
    if remote.is_empty()
        || remote.len() > 255
        || !remote
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'/' | b'%' | b'_' | b'-'))
    {
        return Err(ApiError::BadRequest(
            "Invalid remote access host pattern. Use '%', an IP address, CIDR, or hostname.".into(),
        ));
    }

    let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
    if engine.is_live_pelican() {
        if let Some(pid) = engine.parse_pelican_server_id(&srv.provider_resource_id) {
            let available_hosts = engine.list_database_hosts().await.unwrap_or_default();
            let host_id = match payload.host {
                Some(h) if h > 0 && available_hosts.iter().any(|x| x.id == h) => h,
                _ => available_hosts
                    .first()
                    .map(|x| x.id)
                    .ok_or_else(|| {
                        ApiError::BadRequest(
                            "No managed shared database host is attached to this Pelican node yet. Deploy PostgreSQL or MariaDB from the OCD App Store instead."
                                .into(),
                        )
                    })?,
            };
            let created = engine
                .create_server_database(pid, &db_name, remote, host_id)
                .await
                .map_err(|e| {
                    tracing::error!("Pelican database creation failed for {}: {}", id, e);
                    ApiError::Internal("Failed to create container database".into())
                })?;
            let detail = format!("Created the database {} for \"{}\"", created.database, srv.name);
            by_customer(&state, &auth.0, "services", "database_created", srv.id, detail);
            return Ok(Json(serde_json::to_value(created).unwrap_or_else(|_| json!({}))));
        }
    }

    // Local fallback when Pelican server isn't live-linked yet
    let mut cfg = srv.config.clone();
    if !cfg.is_object() {
        cfg = json!({});
    }
    let new_id = (chrono::Utc::now().timestamp() % 100_000).abs();
    let entry = json!({
        "id": new_id,
        "server": 1,
        "host": payload.host.unwrap_or(1),
        "database": format!("s1_{}", db_name),
        "username": format!("u1_{}", vaultscope_common::crypto::generate_random_secret(8).to_ascii_lowercase()),
        "remote": remote,
        "max_connections": 0
    });
    if let Some(obj) = cfg.as_object_mut() {
        let mut arr = obj
            .get("pelican_databases")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        arr.push(entry.clone());
        obj.insert("pelican_databases".to_string(), Value::Array(arr));
    }
    sqlx::query("UPDATE services SET config = $1, updated_at = now() WHERE id = $2")
        .bind(cfg)
        .bind(srv.id)
        .execute(&state.db)
        .await?;

    Ok(Json(entry))
}

#[derive(Serialize, ToSchema)]
pub(crate) struct DatabasePasswordResponse {
    password: String,
}

/// Creating or resetting a database never tells its password, so the customer asks for it here.
#[utoipa::path(
    get,
    path = "/instances/{id}/databases/{db_id}/password",
    tag = "Storefront OCD",
    security(("bearer_auth" = [])),
    params(
        ("id" = Uuid, Path, description = "Service ID"),
        ("db_id" = i64, Path, description = "Pelican Database ID")
    ),
    responses((status = 200, description = "Password of a managed database. Only for the customer in the browser: neither API keys nor support sessions get it.", body = DatabasePasswordResponse))
)]
pub(crate) async fn get_instance_database_password(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path((id, db_id)): Path<(Uuid, i64)>,
) -> Result<impl IntoResponse, ApiError> {
    if crate::auth::is_impersonated_session(&auth.0) {
        return Err(ApiError::Forbidden);
    }
    let (srv, _) = require_running_ocd_service(&state.db, id, auth.0.sub).await?;
    let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
    let gone = || ApiError::NotFound("Container database not found".into());
    let pid = engine
        .is_live_pelican()
        .then(|| engine.parse_pelican_server_id(&srv.provider_resource_id))
        .flatten()
        .ok_or_else(gone)?;
    let failed = |e| {
        tracing::error!("Pelican database password lookup failed for {}/{}: {}", id, db_id, e);
        ApiError::Internal("Failed to load container database password".into())
    };
    let owned = engine.list_server_databases(pid).await.map_err(failed)?;
    if !owned.iter().any(|d| d.id == db_id) {
        return Err(gone());
    }
    let password = engine.server_database_password(pid, db_id).await.map_err(failed)?.ok_or_else(gone)?;
    let detail = format!("Viewed the password of a database of \"{}\"", srv.name);
    by_customer(&state, &auth.0, "security", "credentials_viewed", srv.id, detail);
    Ok(([(axum::http::header::CACHE_CONTROL, "no-store")], Json(DatabasePasswordResponse { password })))
}

#[utoipa::path(
    post,
    path = "/instances/{id}/databases/{db_id}/reset-password",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(
        ("id" = Uuid, Path, description = "Service ID"),
        ("db_id" = i64, Path, description = "Pelican Database ID")
    ),
    responses((status = 200, description = "Reset Pelican database password (`POST /api/application/servers/{server}/databases/{database}/reset-password`)", body = OkResponse))
)]
pub(crate) async fn reset_instance_database_password(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path((id, db_id)): Path<(Uuid, i64)>,
) -> Result<Json<Value>, ApiError> {
    if crate::auth::is_impersonated_session(&auth.0) {
        return Err(ApiError::Forbidden);
    }
    let (srv, _) = require_running_ocd_service(&state.db, id, auth.0.sub).await?;

    let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
    if engine.is_live_pelican() {
        if let Some(pid) = engine.parse_pelican_server_id(&srv.provider_resource_id) {
            let owned_dbs = engine.list_server_databases(pid).await.map_err(|e| {
                tracing::error!("Pelican database lookup failed for {}/{}: {}", id, db_id, e);
                ApiError::Internal("Failed to verify container database ownership".into())
            })?;
            if !owned_dbs.iter().any(|d| d.id == db_id) {
                return Err(ApiError::NotFound("Container database not found".into()));
            }
            engine
                .reset_server_database_password(pid, db_id)
                .await
                .map_err(|e| {
                    tracing::error!("Pelican database password reset failed for {}/{}: {}", id, db_id, e);
                    ApiError::Internal("Failed to reset container database password".into())
                })?;
            let detail = format!("Set a new password for a database of \"{}\"", srv.name);
            by_customer(&state, &auth.0, "services", "database_password_reset", srv.id, detail);
        }
    }
    Ok(Json(json!({ "ok": true })))
}

#[utoipa::path(
    delete,
    path = "/instances/{id}/databases/{db_id}",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(
        ("id" = Uuid, Path, description = "Service ID"),
        ("db_id" = i64, Path, description = "Pelican Database ID")
    ),
    responses((status = 200, description = "Delete Pelican server database (`DELETE /api/application/servers/{server}/databases/{database}`)", body = OkResponse))
)]
pub(crate) async fn delete_instance_database(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path((id, db_id)): Path<(Uuid, i64)>,
) -> Result<Json<Value>, ApiError> {
    let (srv, _) = require_running_ocd_service(&state.db, id, auth.0.sub).await?;

    let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
    if engine.is_live_pelican() {
        if let Some(pid) = engine.parse_pelican_server_id(&srv.provider_resource_id) {
            let owned_dbs = engine.list_server_databases(pid).await.map_err(|e| {
                tracing::error!("Pelican database lookup failed for {}/{}: {}", id, db_id, e);
                ApiError::Internal("Failed to verify container database ownership".into())
            })?;
            if !owned_dbs.iter().any(|d| d.id == db_id) {
                return Err(ApiError::NotFound("Container database not found".into()));
            }
            engine
                .delete_server_database(pid, db_id)
                .await
                .map_err(|e| {
                    tracing::error!("Pelican database delete failed for {}/{}: {}", id, db_id, e);
                    ApiError::Internal("Failed to delete container database".into())
                })?;
            let detail = format!("Deleted a database of \"{}\"", srv.name);
            by_customer(&state, &auth.0, "services", "database_deleted", srv.id, detail);
        }
    } else {
        let mut cfg = srv.config.clone();
        if let Some(obj) = cfg.as_object_mut() {
            if let Some(arr) = obj.get("pelican_databases").and_then(|v| v.as_array()) {
                let filtered: Vec<Value> = arr
                    .iter()
                    .filter(|item| item.get("id").and_then(|v| v.as_i64()) != Some(db_id))
                    .cloned()
                    .collect();
                obj.insert("pelican_databases".to_string(), Value::Array(filtered));
                sqlx::query("UPDATE services SET config = $1, updated_at = now() WHERE id = $2")
                    .bind(cfg)
                    .bind(srv.id)
                    .execute(&state.db)
                    .await?;
            }
        }
    }
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize, Default, IntoParams)]
pub(crate) struct DomainListParams {
    service_id: Option<Uuid>,
}

async fn count_customer_active_ocd_services(
    db: &sqlx::PgPool,
    customer_id: Uuid,
) -> Result<i64, sqlx::Error> {
    let count: i64 = sqlx::query_scalar(
        r#"SELECT COUNT(*)
           FROM services s
           JOIN products p ON s.product_id = p.id
           WHERE s.customer_id = $1
             AND s.status != 'terminated'::service_status
             AND (
                 LOWER(COALESCE(p.category, '')) IN ('odp', 'ocd')
                 OR COALESCE(p.provider, '') = 'ocd_engine'
                 OR (s.ocd_template_slug IS NOT NULL AND s.ocd_target_node_id IS NOT NULL)
             )"#,
    )
    .bind(customer_id)
    .fetch_one(db)
    .await?;
    Ok(count)
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct PartnerAddonGrantRow {
    extra_subdomains: i32,
    expires_at: chrono::DateTime<chrono::Utc>,
}

/// Best currently-valid partner add-on grant for the customer. A grant only counts while
/// it has not expired AND the partner-claimed service still exists and is not terminated.
async fn active_partner_domain_grant<'e, E>(
    ex: E,
    customer_id: Uuid,
) -> Result<Option<PartnerAddonGrantRow>, ApiError>
where
    E: sqlx::PgExecutor<'e>,
{
    let row = sqlx::query_as::<_, PartnerAddonGrantRow>(
        r#"SELECT g.extra_subdomains, g.expires_at
           FROM partner_addon_grants g
           JOIN services s ON s.id = g.service_id
           WHERE g.customer_id = $1
             AND g.addon_type = 'ocd_domain'
             AND g.expires_at > now()
             AND s.status != 'terminated'::service_status
           ORDER BY g.expires_at DESC
           LIMIT 1"#,
    )
    .bind(customer_id)
    .fetch_optional(ex)
    .await?;
    Ok(row)
}

/// A verified address works only once the ingress has its certificate, some seconds later. Until
/// then browsers show a TLS error, so each `issuing` address is asked for before it counts as active.
async fn note_certificates(db: &sqlx::PgPool, engine: &ocd_engine::OcdEngine, domains: &mut [OcdDomain]) -> Result<(), ApiError> {
    // Without a panel (development, tests) there is no ingress either.
    let live = engine.is_live_pelican();
    let mut asked = tokio::task::JoinSet::new();
    for (at, domain) in domains.iter().enumerate().filter(|(_, d)| d.dns_verified && d.tls_status == "issuing").take(10) {
        let (engine, name) = (engine.clone(), domain.domain.clone());
        asked.spawn(async move { (at, !live || engine.https_ready(&name).await) });
    }
    while let Some(answer) = asked.join_next().await {
        if let Ok((at, true)) = answer {
            sqlx::query("UPDATE ocd_domains SET tls_status = 'active', updated_at = now() WHERE id = $1 AND tls_status = 'issuing'")
                .bind(domains[at].id)
                .execute(db)
                .await?;
            domains[at].tls_status = "active".into();
        }
    }
    Ok(())
}

#[utoipa::path(
    get,
    path = "/domains",
    tag = "Storefront OCD",
    security(("bearer_auth" = [])),
    params(DomainListParams),
    responses((status = 200, description = "List customer OCD subdomains, custom domains, quota, and account-level €1.99/mo domain add-on status", body = Value))
)]
pub(crate) async fn list_ocd_domains(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Query(params): Query<DomainListParams>,
    api_key: Option<axum::Extension<crate::auth::AuthenticatedApiKey>>,
) -> Result<Json<Value>, ApiError> {
    let mut all_domains: Vec<OcdDomain> = sqlx::query_as(
        r#"SELECT d.*
           FROM ocd_domains d
           JOIN services s ON s.id = d.service_id
           WHERE d.customer_id = $1
             AND s.status != 'terminated'::service_status
           ORDER BY d.created_at DESC"#,
    )
    .bind(auth.0.sub)
    .fetch_all(&state.db)
    .await?;

    let addon: Option<OcdDomainAddon> = sqlx::query_as(
        "SELECT * FROM ocd_domain_addons WHERE customer_id = $1",
    )
    .bind(auth.0.sub)
    .fetch_optional(&state.db)
    .await?;

    let addon_paid_active = addon
        .as_ref()
        .is_some_and(|a| a.status.eq_ignore_ascii_case("active"));
    let partner_grant = active_partner_domain_grant(&state.db, auth.0.sub).await?;
    let addon_active = addon_paid_active || partner_grant.is_some();

    let active_ocd_count = count_customer_active_ocd_services(&state.db, auth.0.sub).await?;
    let free_subdomains = active_ocd_count;
    let extra_subdomains = if addon_paid_active {
        addon.as_ref().map(|a| a.extra_subdomains as i64).unwrap_or(5)
    } else if let Some(g) = partner_grant.as_ref() {
        g.extra_subdomains as i64
    } else {
        0
    };
    let total_subdomain_limit = free_subdomains + extra_subdomains;

    let used_subdomains = all_domains
        .iter()
        .filter(|d| d.domain_type == "vaultscope_subdomain")
        .count() as i64;
    let used_custom_domains = all_domains
        .iter()
        .filter(|d| d.domain_type == "custom_domain")
        .count() as i64;

    let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
    note_certificates(&state.db, &engine, &mut all_domains).await?;

    let filtered_domains: Vec<OcdDomain> = match params.service_id {
        Some(sid) => all_domains.into_iter().filter(|d| d.service_id == sid).collect(),
        None => all_domains,
    };
    // The contract is about the whole account, and none of the business of a key for some services.
    let (addon, partner_grant) = if api_key.as_deref().is_some_and(|key| key.reach.is_some()) { (None, None) } else { (addon, partner_grant) };
    let filtered_domains: Vec<OcdDomain> = filtered_domains.into_iter().filter(|d| api_key.as_deref().is_none_or(|key| key.sees(d.service_id))).collect();

    Ok(Json(json!({
        "domains": filtered_domains,
        "quota": {
            "subdomain_base": engine.base_domain,
            "active_ocd_count": active_ocd_count,
            "free_subdomains_included": free_subdomains,
            "addon_extra_subdomains": extra_subdomains,
            "total_subdomain_limit": total_subdomain_limit,
            "used_subdomains": used_subdomains,
            "remaining_subdomains": (total_subdomain_limit - used_subdomains).max(0),
            "custom_domains_unlocked": addon_active,
            "custom_domains_limit": if addon_active { Value::String("unlimited".into()) } else { Value::Number(0.into()) },
            "used_custom_domains": used_custom_domains,
        },
        "addon": {
            "active": addon_active,
            "price_eur": "1.99",
            "billing_cycle": "monthly",
            "billing_scope": "account",
            "extra_subdomains": 5,
            "unlimited_custom_domains": true,
            "subscription": addon,
            "partner_grant": partner_grant.as_ref().map(|g| json!({
                "active": true,
                "expires_at": g.expires_at,
                "extra_subdomains": g.extra_subdomains,
                "unlimited_custom_domains": true,
                "paid_subscription_active": addon_paid_active,
            })),
        }
    })))
}

#[derive(Deserialize, Default, ToSchema)]
pub(crate) struct ActivateDomainAddonPayload {
    #[serde(default)]
    payment_intent_id: Option<String>,
}

async fn resolve_addon_pricing(
    db: &sqlx::PgPool,
) -> Result<(rust_decimal::Decimal, rust_decimal::Decimal, rust_decimal::Decimal, rust_decimal::Decimal, i64), ApiError> {
    use rust_decimal::prelude::ToPrimitive;
    let subtotal = rust_decimal::Decimal::new(199, 2);
    let setting_rows: Vec<(String, Value)> = sqlx::query_as(
        "SELECT key, value FROM settings WHERE key IN ('taxMode', 'defaultTaxRate', 'tax_rate_percent')",
    )
    .fetch_all(db)
    .await?;
    let mut tax_mode: Option<String> = None;
    let mut tax_rate_override: Option<rust_decimal::Decimal> = None;
    for (k, v) in setting_rows {
        match k.as_str() {
            "taxMode" => {
                if let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    tax_mode = Some(s.to_string());
                }
            }
            "defaultTaxRate" | "tax_rate_percent" => {
                let parsed = if let Some(s) = v.as_str() {
                    s.trim().parse::<rust_decimal::Decimal>().ok()
                } else if let Some(n) = v.as_f64() {
                    rust_decimal::Decimal::try_from(n).ok()
                } else {
                    v.as_i64().map(rust_decimal::Decimal::from)
                };
                if let Some(d) = parsed.filter(|d| {
                    *d >= rust_decimal::Decimal::ZERO && *d <= rust_decimal::Decimal::from(100)
                }) {
                    tax_rate_override = Some(d.round_dp(2));
                }
            }
            _ => {}
        }
    }
    let tax_rate = if tax_mode
        .as_deref()
        .is_some_and(|m| m.eq_ignore_ascii_case("small_business"))
    {
        rust_decimal::Decimal::ZERO
    } else {
        tax_rate_override.unwrap_or(rust_decimal::Decimal::ZERO)
    };
    let tax_amount = (subtotal * (tax_rate / rust_decimal::Decimal::from(100))).round_dp(2);
    let total = (subtotal + tax_amount).round_dp(2);
    let total_cents = (total * rust_decimal::Decimal::from(100))
        .round()
        .to_i64()
        .unwrap_or(199);
    Ok((subtotal, tax_rate, tax_amount, total, total_cents))
}

#[utoipa::path(
    post,
    path = "/domains/addon/payment-intent",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    responses((status = 200, description = "Create Stripe PaymentIntent for €1.99/mo Account-Level OCD Domain Add-On", body = Value))
)]
pub(crate) async fn create_ocd_domain_addon_payment_intent(
    auth: AuthCustomer,
    State(state): State<AppState>,
) -> Result<Json<Value>, ApiError> {
    let stripe_secret = state
        .config
        .stripe_secret_key
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::BadRequest("Stripe payment processing is not configured".into()))?;

    let (subtotal, tax_rate, tax_amount, total, total_cents) = resolve_addon_pricing(&state.db).await?;
    let amount_cents = total_cents.max(50);

    let client = crate::routes::storefront::orders::stripe_http_client()?;
    let params = [
        ("amount", amount_cents.to_string()),
        ("currency", "eur".to_string()),
        ("automatic_payment_methods[enabled]", "true".to_string()),
        ("metadata[purpose]", "ocd_domain_addon".to_string()),
        ("metadata[customer_id]", auth.0.sub.to_string()),
        (
            "description",
            "VaultScope Account-Level OCD Domain & Subdomain Add-On (€1.99/mo)".to_string(),
        ),
    ];

    let resp = client
        .post("https://api.stripe.com/v1/payment_intents")
        .basic_auth(stripe_secret, Option::<&str>::None)
        .form(&params)
        .send()
        .await
        .map_err(|_| ApiError::Internal("Failed to contact Stripe".into()))?;

    if !resp.status().is_success() {
        return Err(ApiError::BadRequest("Failed to initialize Stripe payment".into()));
    }
    let body: Value = resp
        .json()
        .await
        .map_err(|_| ApiError::Internal("Invalid Stripe response".into()))?;
    let client_secret = body["client_secret"]
        .as_str()
        .ok_or_else(|| ApiError::Internal("Missing client_secret in Stripe response".into()))?;
    let pi_id = body["id"].as_str().unwrap_or_default();

    let pub_key: String = sqlx::query_scalar(
        "SELECT value #>> '{}' FROM settings WHERE key IN ('stripe_publishable_key', 'stripe_public_key') LIMIT 1",
    )
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten()
    .unwrap_or_default();

    Ok(Json(json!({
        "client_secret": client_secret,
        "payment_intent_id": pi_id,
        "publishable_key": pub_key,
        "subtotal": subtotal,
        "tax_rate": tax_rate,
        "tax_amount": tax_amount,
        "total": total,
        "currency": "EUR",
    })))
}

#[utoipa::path(
    post,
    path = "/domains/addon",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    request_body = ActivateDomainAddonPayload,
    responses((status = 200, description = "Activate Account-Level OCD Domain & Subdomain Pack (€1.99/mo per Account)", body = Value))
)]
pub(crate) async fn activate_ocd_domain_addon(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Json(payload): Json<ActivateDomainAddonPayload>,
) -> Result<Json<Value>, ApiError> {
    let (subtotal, tax_rate, tax_amount, total, expected_cents) =
        resolve_addon_pricing(&state.db).await?;

    // Check if the customer already has an active, paid-up subscription (e.g. un-canceling)
    let pre_existing: Option<OcdDomainAddon> = sqlx::query_as(
        "SELECT * FROM ocd_domain_addons WHERE customer_id = $1",
    )
    .bind(auth.0.sub)
    .fetch_optional(&state.db)
    .await?;
    let now_utc = chrono::Utc::now();
    let can_resume_paid = pre_existing
        .as_ref()
        .is_some_and(|a| a.status.eq_ignore_ascii_case("active") && a.next_due > now_utc);

    let verified_pi_id: Option<String> = if let Some(ref raw_pi) = payload.payment_intent_id {
        let pi_id = crate::routes::storefront::orders::validate_stripe_payment_intent_id(raw_pi.trim())?
            .to_string();

        let stripe_secret = state
            .config
            .stripe_secret_key
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ApiError::BadRequest("Stripe payment verification is not configured on this server".into())
            })?;

        let client = crate::routes::storefront::orders::stripe_http_client()?;
        let resp = client
            .get(format!("https://api.stripe.com/v1/payment_intents/{}", pi_id))
            .basic_auth(stripe_secret, Option::<&str>::None)
            .send()
            .await
            .map_err(|_| ApiError::Internal("Payment verification failed".into()))?;
        if !resp.status().is_success() {
            return Err(ApiError::BadRequest("Invalid or unverified payment intent".into()));
        }
        let pi_data: Value = resp
            .json()
            .await
            .map_err(|_| ApiError::Internal("Invalid response from payment provider".into()))?;
        let status = pi_data["status"].as_str().unwrap_or("");
        if status != "succeeded" {
            return Err(ApiError::BadRequest(format!(
                "Payment has not succeeded yet (status: {status})"
            )));
        }
        let currency_ok = pi_data["currency"]
            .as_str()
            .is_some_and(|c| c.eq_ignore_ascii_case("eur"));
        if !currency_ok {
            return Err(ApiError::BadRequest("Payment currency must be EUR".into()));
        }
        if pi_data["metadata"]["purpose"].as_str() != Some("ocd_domain_addon") {
            return Err(ApiError::BadRequest(
                "Payment intent is not valid for OCD Domain Add-On".into(),
            ));
        }
        let expected_customer = auth.0.sub.to_string();
        if pi_data["metadata"]["customer_id"].as_str() != Some(expected_customer.as_str()) {
            return Err(ApiError::BadRequest(
                "Payment intent does not belong to this customer".into(),
            ));
        }
        let amount_received = pi_data["amount_received"].as_i64().unwrap_or(0);
        if amount_received < expected_cents.max(50) {
            return Err(ApiError::BadRequest(
                "Payment amount insufficient for €1.99 OCD Domain Add-On".into(),
            ));
        }
        Some(pi_id)
    } else if can_resume_paid {
        None
    } else {
        return Err(ApiError::BadRequest(
            "A verified Stripe payment_intent_id is required to activate the €1.99/mo OCD Domain Add-On.".into(),
        ));
    };

    let mut tx = state.db.begin().await?;

    if let Some(ref pi_id) = verified_pi_id {
        let used_in_services: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM services WHERE stripe_payment_intent_id = $1")
                .bind(pi_id)
                .fetch_optional(&mut *tx)
                .await?;
        let used_in_invoices: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM invoices WHERE stripe_payment_intent_id = $1")
                .bind(pi_id)
                .fetch_optional(&mut *tx)
                .await?;
        let used_in_addons: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM ocd_domain_addons WHERE stripe_payment_intent_id = $1")
                .bind(pi_id)
                .fetch_optional(&mut *tx)
                .await?;
        if used_in_services.is_some() || used_in_invoices.is_some() || used_in_addons.is_some() {
            return Err(ApiError::BadRequest(
                "This payment intent has already been used".into(),
            ));
        }
    }

    let existing: Option<OcdDomainAddon> = sqlx::query_as(
        "SELECT * FROM ocd_domain_addons WHERE customer_id = $1 FOR UPDATE",
    )
    .bind(auth.0.sub)
    .fetch_optional(&mut *tx)
    .await?;

    if existing
        .as_ref()
        .is_some_and(|a| a.status.eq_ignore_ascii_case("suspended"))
    {
        let has_unpaid_addon_invoice: bool = sqlx::query_scalar(
            r#"SELECT EXISTS(
                   SELECT 1 FROM invoices
                   WHERE customer_id = $1
                     AND status IN ('pending'::invoice_status, 'overdue'::invoice_status)
                     AND notes LIKE '%OCD Domain & Subdomain Add-On%'
               )"#,
        )
        .bind(auth.0.sub)
        .fetch_one(&mut *tx)
        .await?;
        if has_unpaid_addon_invoice {
            return Err(ApiError::BadRequest(
                "Your Domain Add-On is suspended due to an unpaid invoice. Please pay the open invoice in Billing to reactivate it.".into(),
            ));
        }
    }

    let was_already_active_and_current = existing.as_ref().is_some_and(|a| {
        a.status.eq_ignore_ascii_case("active") && a.next_due > now_utc
    });

    let addon: OcdDomainAddon = sqlx::query_as(
        r#"INSERT INTO ocd_domain_addons (
               customer_id, status, price_eur, extra_subdomains, unlimited_custom_domains,
               cancel_at_period_end, next_due, stripe_payment_intent_id
           )
           VALUES ($1, 'active', 1.99, 5, true, false, now() + interval '1 month', $2)
           ON CONFLICT (customer_id) DO UPDATE SET
               status = 'active',
               price_eur = 1.99,
               extra_subdomains = 5,
               unlimited_custom_domains = true,
               cancel_at_period_end = false,
               next_due = CASE
                   WHEN ocd_domain_addons.status != 'active' OR ocd_domain_addons.next_due <= now()
                   THEN now() + interval '1 month'
                   ELSE ocd_domain_addons.next_due
               END,
               stripe_payment_intent_id = COALESCE($2, ocd_domain_addons.stripe_payment_intent_id),
               updated_at = now()
           RETURNING *"#,
    )
    .bind(auth.0.sub)
    .bind(verified_pi_id.as_deref())
    .fetch_one(&mut *tx)
    .await?;

    // Generate a paid invoice for €1.99 if newly activated or renewed
    let mut created_invoice_number: Option<String> = None;
    if !was_already_active_and_current {
        let invoice_id = Uuid::now_v7();
        let seq_num: i64 = sqlx::query_scalar("SELECT nextval('invoice_number_seq')")
            .fetch_one(&mut *tx)
            .await?;
        let inv_num = format!(
            "INV-{}-{:06}",
            chrono::Utc::now().format("%Y%m"),
            seq_num
        );
        let today = chrono::Utc::now().date_naive();
        let due_date = today + chrono::Duration::days(7);
        let is_paid = verified_pi_id.is_some();

        sqlx::query(
            r#"INSERT INTO invoices (
                   id, invoice_number, customer_id, status, subtotal, tax_rate, tax_amount, total,
                   issue_date, due_date, paid_at, stripe_payment_intent_id, notes
               )
               VALUES (
                   $1, $2, $3,
                   CASE WHEN $8 THEN 'paid'::invoice_status ELSE 'pending'::invoice_status END,
                   $4, $5, $6, $7, $9, $10,
                   CASE WHEN $8 THEN now() ELSE NULL END,
                   $11,
                   'Account-Level OCD Domain & Subdomain Add-On (€1.99/mo — Unlimited Custom Domains + 5 VaultScope Subdomains)'
               )"#,
        )
        .bind(invoice_id)
        .bind(&inv_num)
        .bind(auth.0.sub)
        .bind(subtotal)
        .bind(tax_rate)
        .bind(tax_amount)
        .bind(total)
        .bind(is_paid)
        .bind(today)
        .bind(due_date)
        .bind(verified_pi_id.as_deref())
        .execute(&mut *tx)
        .await?;
        vaultscope_db::billing::keep_address(&mut *tx, invoice_id).await?;

        sqlx::query(
            r#"INSERT INTO invoice_line_items (id, invoice_id, description, quantity, unit_price, total, service_id, sort_order)
               VALUES ($1, $2, 'OCD Account Domain Add-On (Unlimited Custom Domains + 5 Additional VaultScope Subdomains)', 1, $3, $3, NULL, 0)"#,
        )
        .bind(Uuid::now_v7())
        .bind(invoice_id)
        .bind(subtotal)
        .execute(&mut *tx)
        .await?;

        created_invoice_number = Some(inv_num);
    }

    tx.commit().await?;
    by_customer(&state, &auth.0, "billing", "domain_addon_booked", "Domain Add-On", "Booked or kept the Domain Add-On");

    Ok(Json(json!({
        "ok": true,
        "addon": addon,
        "invoice_number": created_invoice_number,
        "message": "Account-Level OCD Domain Add-On (€1.99/mo) activated! You now have Unlimited Custom Domains + 5 additional VaultScope subdomains across your account."
    })))
}

#[utoipa::path(
    delete,
    path = "/domains/addon",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    responses((status = 200, description = "Cancel Account-Level OCD Domain Add-On at period end", body = Value))
)]
pub(crate) async fn cancel_ocd_domain_addon(
    auth: AuthCustomer,
    State(state): State<AppState>,
) -> Result<Json<Value>, ApiError> {
    let updated: Option<OcdDomainAddon> = sqlx::query_as(
        r#"UPDATE ocd_domain_addons
           SET cancel_at_period_end = true,
               updated_at = now()
           WHERE customer_id = $1
           RETURNING *"#,
    )
    .bind(auth.0.sub)
    .fetch_optional(&state.db)
    .await?;

    let Some(addon) = updated else {
        return Err(ApiError::NotFound(
            "No active OCD Domain Add-On found on this account".into(),
        ));
    };

    by_customer(&state, &auth.0, "billing", "domain_addon_cancelled", "Domain Add-On", "Cancelled the Domain Add-On at period end");

    Ok(Json(json!({
        "ok": true,
        "addon": addon,
        "message": "OCD Account Domain Add-On scheduled for cancellation at period end."
    })))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct CreateOcdDomainPayload {
    service_id: Uuid,
    /// Either `"vaultscope_subdomain"` or `"custom_domain"`
    domain_type: String,
    /// For `"vaultscope_subdomain"`, either the prefix (`"my-cloud"`) or `"my-cloud.vaultscope.dev"`.
    /// For `"custom_domain"`, the full FQDN (`"cloud.example.com"`).
    domain: String,
    #[serde(default)]
    target_port: Option<i32>,
}

fn validate_fqdn(raw: &str) -> Result<String, ApiError> {
    let lower = raw
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if lower.len() < 4 || lower.len() > 253 || !lower.contains('.') {
        return Err(ApiError::BadRequest(
            "Invalid domain name. Please enter a valid hostname (e.g. app.example.com).".into(),
        ));
    }
    for label in lower.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            return Err(ApiError::BadRequest(format!(
                "Invalid domain label '{}' in '{}'",
                label, lower
            )));
        }
    }
    Ok(lower)
}

#[utoipa::path(
    post,
    path = "/domains",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    request_body = CreateOcdDomainPayload,
    responses((status = 200, description = "Configure a VaultScope subdomain or custom domain route for an OCD instance (requires explicit verification setup)", body = OcdDomain))
)]
pub(crate) async fn create_ocd_domain(
    auth: AuthCustomer,
    State(state): State<AppState>,
    api_key: Option<axum::Extension<crate::auth::AuthenticatedApiKey>>,
    Json(payload): Json<CreateOcdDomainPayload>,
) -> Result<Json<OcdDomain>, ApiError> {
    if api_key.as_deref().is_some_and(|key| !key.sees(payload.service_id)) {
        return Err(ApiError::ForbiddenMsg("This API key only counts for some of your services, and this isn't one of them.".into()));
    }
    // 1. Verify the target service belongs to this customer, is an OCD product, and is actively running
    let (srv, _product) = require_running_ocd_service(&state.db, payload.service_id, auth.0.sub).await?;
    let game = game_route_for_service(&state.db, &srv).await?;

    let dtype = payload.domain_type.trim().to_ascii_lowercase();
    if dtype != "vaultscope_subdomain" && dtype != "custom_domain" {
        return Err(ApiError::BadRequest(
            "domain_type must be 'vaultscope_subdomain' or 'custom_domain'".into(),
        ));
    }

    // 2. Serialize concurrent domain creations per customer to prevent TOCTOU quota bypass,
    // and insert the DB row BEFORE calling Cloudflare DNS so duplicate domains fail closed without overwriting existing DNS records.
    let mut tx = state.db.begin().await?;
    let _: Option<Uuid> = sqlx::query_scalar("SELECT id FROM customers WHERE id = $1 FOR UPDATE")
        .bind(auth.0.sub)
        .fetch_optional(&mut *tx)
        .await?;

    let addon: Option<OcdDomainAddon> = sqlx::query_as(
        "SELECT * FROM ocd_domain_addons WHERE customer_id = $1",
    )
    .bind(auth.0.sub)
    .fetch_optional(&mut *tx)
    .await?;
    let addon_paid_active = addon
        .as_ref()
        .is_some_and(|a| a.status.eq_ignore_ascii_case("active"));
    let partner_grant = active_partner_domain_grant(&mut *tx, auth.0.sub).await?;
    let addon_active = addon_paid_active || partner_grant.is_some();

    let active_ocd_count = count_customer_active_ocd_services(&state.db, auth.0.sub).await?;
    let free_subdomains = active_ocd_count;
    let extra_subdomains = if addon_paid_active {
        addon.as_ref().map(|a| a.extra_subdomains as i64).unwrap_or(5)
    } else if let Some(g) = partner_grant.as_ref() {
        g.extra_subdomains as i64
    } else {
        0
    };
    let total_subdomain_limit = free_subdomains + extra_subdomains;

    if dtype == "custom_domain" && !addon_active {
        return Err(ApiError::BadRequest(
            "Routing your own custom domain requires the Account-Level OCD Domain Add-On (€1.99/mo per Account), which unlocks Unlimited Custom Domains + 5 additional VaultScope subdomains.".into(),
        ));
    }

    if dtype == "vaultscope_subdomain" {
        let used_subdomains: i64 = sqlx::query_scalar(
            r#"SELECT COUNT(*)
               FROM ocd_domains d
               JOIN services s ON s.id = d.service_id
               WHERE d.customer_id = $1
                 AND d.domain_type = 'vaultscope_subdomain'
                 AND s.status != 'terminated'::service_status"#,
        )
        .bind(auth.0.sub)
        .fetch_one(&mut *tx)
        .await?;

        if used_subdomains >= total_subdomain_limit {
            if !addon_active {
                return Err(ApiError::BadRequest(format!(
                    "You have used all {} free VaultScope subdomain slot(s) (1 per active OCD instance). Activate the Account Domain Add-On (€1.99/mo per Account) to unlock +5 additional VaultScope subdomains and Unlimited Custom Domains.",
                    total_subdomain_limit
                )));
            } else {
                return Err(ApiError::BadRequest(format!(
                    "You have reached your account's maximum of {} VaultScope subdomains ({} free from OCD instances + 5 from Account Add-On). You can still add Unlimited Custom Domains!",
                    total_subdomain_limit, free_subdomains
                )));
            }
        }
    }

    let engine = state.config.ocd_engine_connector(Some(&state.db)).await;

    // 3. Normalize & validate domain name
    let base_domain = engine.base_domain.as_str();
    let normalized_domain = if dtype == "vaultscope_subdomain" {
        let raw_clean = payload
            .domain
            .trim()
            .to_ascii_lowercase()
            .trim_end_matches('.')
            .to_string();
        let prefix = raw_clean
            .strip_suffix(&format!(".{}", base_domain))
            .or_else(|| raw_clean.strip_suffix(".ocd.vaultscope.de"))
            .unwrap_or(&raw_clean)
            .trim();
        if prefix.len() < 2
            || prefix.len() > 48
            || prefix.contains('.')
            || prefix.starts_with('-')
            || prefix.ends_with('-')
            || !prefix
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            return Err(ApiError::BadRequest(
                "VaultScope subdomain prefix must be 2..48 lowercase alphanumeric characters or hyphens (e.g. 'my-cloud').".into(),
            ));
        }
        const RESERVED_PREFIXES: &[&str] = &[
            "fsn1", "fra1", "ocd", "panel", "wings", "sftp", "mail", "smtp", "imap", "api",
            "admin", "camos", "www", "auth", "billing", "status", "ns1", "ns2",
        ];
        if RESERVED_PREFIXES.contains(&prefix) {
            return Err(ApiError::BadRequest(format!(
                "Subdomain prefix '{}' is reserved by VaultScope infrastructure. Please choose another prefix.",
                prefix
            )));
        }
        format!("{}.{}", prefix, base_domain)
    } else {
        let fqdn = validate_fqdn(&payload.domain)?;
        if fqdn.ends_with(&format!(".{}", base_domain))
            || fqdn == base_domain
            || fqdn.ends_with(".ocd.vaultscope.de")
            || fqdn == "ocd.vaultscope.de"
        {
            return Err(ApiError::BadRequest(format!(
                "For *.{} addresses, please select 'VaultScope Subdomain' instead of 'Custom Domain'.",
                base_domain
            )));
        }
        fqdn
    };

    // 4. Derive and verify target container port from live Pelican allocations when available,
    //    ignoring stale DB-cached ports if Pelican reports the server's current allocations.
    // A game server's names always lead to its game port.
    let target_port = if let Some(g) = &game {
        if !(1..=65535).contains(&g.port) {
            return Err(ApiError::BadRequest(
                "This game server has no port yet. Try again once it has finished installing.".into(),
            ));
        }
        g.port
    } else {
    let stored_ports = collect_stored_ocd_ports(&srv);
    let live_ports = if engine.is_live_pelican() {
        if let Some(pid) = engine.parse_pelican_server_id(&srv.provider_resource_id) {
            if let Ok(p_srv) = engine.get_server(pid).await {
                if let Some(alloc_id) = p_srv.allocation {
                    match engine.list_node_allocations(p_srv.node).await {
                        Ok(allocs) => {
                            let mut ports = Vec::new();
                            if let Some(alloc) = allocs.into_iter().find(|a| a.id == alloc_id) {
                                if let Ok(p) = i32::try_from(alloc.port) {
                                    if (1024..=65535).contains(&p) {
                                        ports.push(p);
                                    }
                                }
                            }
                            Some(ports)
                        }
                        Err(_) => None,
                    }
                } else {
                    Some(Vec::new())
                }
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };
    let allocated_ports = select_authoritative_ocd_ports(live_ports, stored_ports);
    resolve_verified_ocd_target_port(&allocated_ports, payload.target_port)?
    };

    // 5. Generate high-entropy CSPRNG verification token (32 chars = ~190 bits of entropy)
    let token_secret = vaultscope_common::crypto::generate_random_secret(32).to_ascii_lowercase();
    let verification_token = format!("vs-verify-{}", token_secret);
    let routing_host = format!("fsn1.{}", engine.base_domain);
    let routing_target = match &game {
        Some(g) => format!("{}:{}", g.ip, target_port),
        None => format!("{}:{}", routing_host, target_port),
    };
    let routing_mode = if game.is_some() { "game" } else { "https" };
    let srv_service = game.as_ref().and_then(|g| g.srv_service.clone());

    let (
        verification_record_type,
        verification_record_name,
        verification_record_value,
        dns_verified,
        tls_status,
    ) = if dtype == "vaultscope_subdomain" {
        let (record_type, record_value) = match &game {
            Some(g) if srv_service.is_some() => ("A + SRV (Cloudflare Auto-DNS)", g.ip.clone()),
            Some(g) => ("A (Cloudflare Auto-DNS)", g.ip.clone()),
            None => (
                "A (Cloudflare Auto-DNS)",
                format!("{} -> {}", engine.cloudflare_target_ip, routing_target),
            ),
        };
        (
            record_type.to_string(),
            normalized_domain.clone(),
            record_value,
            true,
            if game.is_some() { "active" } else { "issuing" }.to_string(),
        )
    } else {
        (
            "TXT".to_string(),
            format!("_vaultscope-challenge.{}", normalized_domain),
            format!("vs-verify={}", verification_token),
            false,
            "pending_verification".to_string(),
        )
    };

    // Insert into `ocd_domains` FIRST inside the locked transaction so duplicate domain checks fail BEFORE touching Cloudflare
    let mut created: OcdDomain = sqlx::query_as(
        r#"INSERT INTO ocd_domains (
               customer_id, service_id, domain, domain_type, target_port,
               verification_token, verification_record_type, verification_record_name,
               verification_record_value, routing_target, cloudflare_record_id,
               dns_verified, tls_status, verified_at, last_checked_at, routing_mode, srv_service
           )
           VALUES (
               $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NULL, $11, $12,
               CASE WHEN $11 THEN now() ELSE NULL END,
               CASE WHEN $11 THEN now() ELSE NULL END,
               $13, $14
           )
           RETURNING *"#,
    )
    .bind(auth.0.sub)
    .bind(srv.id)
    .bind(&normalized_domain)
    .bind(&dtype)
    .bind(target_port)
    .bind(&verification_token)
    .bind(&verification_record_type)
    .bind(&verification_record_name)
    .bind(&verification_record_value)
    .bind(&routing_target)
    .bind(dns_verified)
    .bind(&tls_status)
    .bind(routing_mode)
    .bind(srv_service.as_deref())
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| {
        if crate::routes::storefront::orders::is_unique_violation(&e) {
            ApiError::BadRequest(format!(
                "Domain '{}' is already registered. Please choose another domain or subdomain.",
                normalized_domain
            ))
        } else {
            ApiError::from(e)
        }
    })?;

    tx.commit().await?;

    // Now that DB uniqueness & quota are committed, provision the Cloudflare DNS record for VaultScope subdomains
    if dtype == "vaultscope_subdomain" {
        let dns = match &game {
            Some(g) => {
                engine
                    .upsert_game_dns_records(
                        &normalized_domain,
                        &g.ip,
                        u16::try_from(target_port).unwrap_or(0),
                        srv_service.as_deref(),
                    )
                    .await
            }
            None => engine.upsert_cloudflare_subdomain_record(&normalized_domain).await,
        };
        match dns {
            Ok(Some(cf_id)) => {
                if let Ok(updated) = sqlx::query_as::<_, OcdDomain>(
                    "UPDATE ocd_domains SET cloudflare_record_id = $1, updated_at = now() WHERE id = $2 RETURNING *",
                )
                .bind(&cf_id)
                .bind(created.id)
                .fetch_one(&state.db)
                .await
                {
                    created = updated;
                }
            }
            Ok(None) => {
                // Cloudflare token not configured yet — mark as pending_dns
                if let Ok(updated) = sqlx::query_as::<_, OcdDomain>(
                    "UPDATE ocd_domains SET dns_verified = false, tls_status = 'pending_dns', updated_at = now() WHERE id = $1 RETURNING *",
                )
                .bind(created.id)
                .fetch_one(&state.db)
                .await
                {
                    created = updated;
                }
            }
            Err(err) => {
                tracing::warn!(domain = %normalized_domain, "Cloudflare DNS upsert failed: {err}");
                if let Ok(updated) = sqlx::query_as::<_, OcdDomain>(
                    "UPDATE ocd_domains SET dns_verified = false, tls_status = 'pending_dns', updated_at = now() WHERE id = $1 RETURNING *",
                )
                .bind(created.id)
                .fetch_one(&state.db)
                .await
                {
                    created = updated;
                }
            }
        }
    }

    // If a VaultScope subdomain was auto-created & verified, also set it as primary hostname if the service didn't have a custom domain yet
    if created.dns_verified {
        let _ = sqlx::query(
            "UPDATE services SET hostname = $1, updated_at = now() WHERE id = $2 AND customer_id = $3",
        )
        .bind(&created.domain)
        .bind(srv.id)
        .bind(auth.0.sub)
        .execute(&state.db)
        .await;
    }
    by_customer(&state, &auth.0, "services", "domain_added", srv.id, format!("Added {} to \"{}\"", created.domain, srv.name));

    Ok(Json(created))
}

#[derive(Deserialize, Default, ToSchema)]
pub(crate) struct VerifyOcdDomainPayload {
    #[serde(default)]
    set_as_primary_hostname: Option<bool>,
}

#[utoipa::path(
    post,
    path = "/domains/{domain_id}/verify",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("domain_id" = Uuid, Path, description = "OCD Domain ID")),
    request_body = VerifyOcdDomainPayload,
    responses((status = 200, description = "Verify DNS / route setup and activate TLS ingress for the OCD domain", body = Value))
)]
pub(crate) async fn verify_ocd_domain(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(domain_id): Path<Uuid>,
    Json(payload): Json<VerifyOcdDomainPayload>,
) -> Result<Json<Value>, ApiError> {
    let dom: OcdDomain = sqlx::query_as(
        "SELECT * FROM ocd_domains WHERE id = $1 AND customer_id = $2",
    )
    .bind(domain_id)
    .bind(auth.0.sub)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::NotFound("OCD domain configuration not found".into()))?;

    if dom.domain_type == "custom_domain" {
        let addon_active: bool = sqlx::query_scalar(
            r#"SELECT EXISTS(SELECT 1 FROM ocd_domain_addons WHERE customer_id = $1 AND LOWER(status) = 'active')
                   OR EXISTS(
                       SELECT 1 FROM partner_addon_grants g
                       JOIN services s ON s.id = g.service_id
                       WHERE g.customer_id = $1
                         AND g.addon_type = 'ocd_domain'
                         AND g.expires_at > now()
                         AND s.status != 'terminated'::service_status
                   )"#,
        )
        .bind(auth.0.sub)
        .fetch_one(&state.db)
        .await?;
        if !addon_active {
            return Err(ApiError::BadRequest(
                "Your Account-Level OCD Domain Add-On (€1.99/mo) is no longer active. Please reactivate it to verify and route custom domains.".into(),
            ));
        }
    }

    let engine = state.config.ocd_engine_connector(Some(&state.db)).await;

    // A game server's names point at its node; look up where that is now.
    let game = if dom.routing_mode == "game" {
        let srv: Option<Service> = sqlx::query_as("SELECT * FROM services WHERE id = $1 AND customer_id = $2")
            .bind(dom.service_id)
            .bind(auth.0.sub)
            .fetch_optional(&state.db)
            .await?;
        match srv {
            Some(srv) => game_route_for_service(&state.db, &srv).await?,
            None => None,
        }
    } else {
        None
    };
    let expected_cname_target = match &game {
        Some(g) => g.ip.clone(),
        None => format!("fsn1.{}", engine.base_domain),
    };

    let (verified, dns_observations, mut newly_cf_id): (bool, Vec<String>, Option<String>) =
        if let Some(g) = game.as_ref().filter(|_| dom.domain_type == "vaultscope_subdomain") {
            // Always re-sync a game name: the server may have moved to another port or node.
            match engine
                .upsert_game_dns_records(&dom.domain, &g.ip, u16::try_from(g.port).unwrap_or(0), g.srv_service.as_deref())
                .await
            {
                Ok(Some(cf_id)) => (
                    true,
                    vec![format!("{} points at {}:{}", dom.domain, g.ip, g.port)],
                    Some(cf_id),
                ),
                Ok(None) => (
                    false,
                    vec!["Cloudflare DNS token is not configured for subdomain verification.".into()],
                    None,
                ),
                Err(err) => {
                    tracing::warn!(domain = %dom.domain, "Cloudflare DNS upsert failed during verify: {err}");
                    (false, vec![format!("Cloudflare DNS provisioning failed for {}.", dom.domain)], None)
                }
            }
        } else if dom.domain_type == "vaultscope_subdomain" {
            if dom.dns_verified && dom.cloudflare_record_id.is_some() {
                (
                    true,
                    vec![
                        format!("Subdomain {} verified under VaultScope DNS zone ({})", dom.domain, engine.base_domain),
                        format!("Ingress route bound to {}", dom.routing_target),
                    ],
                    None,
                )
            } else {
                match engine.upsert_cloudflare_subdomain_record(&dom.domain).await {
                    Ok(Some(cf_id)) => (
                        true,
                        vec![
                            format!("Subdomain {} synced to Cloudflare DNS ({})", dom.domain, engine.base_domain),
                            format!("Ingress route bound to {}", dom.routing_target),
                        ],
                        Some(cf_id),
                    ),
                    Ok(None) => (
                        false,
                        vec!["Cloudflare DNS token is not configured for subdomain verification.".into()],
                        None,
                    ),
                    Err(err) => {
                        tracing::warn!(domain = %dom.domain, "Cloudflare DNS upsert failed during verify: {err}");
                        (
                            false,
                            vec![format!("Cloudflare DNS provisioning failed for {}.", dom.domain)],
                            None,
                        )
                    }
                }
            }
        } else {
            // Live DNS-over-HTTPS verification for Custom Domain (`TXT _vaultscope-challenge.<domain>` + `CNAME`/`A`)
            let (dns_ok, obs) = engine
                .verify_custom_domain_dns(
                    &dom.domain,
                    &dom.verification_record_name,
                    &dom.verification_record_value,
                    &expected_cname_target,
                )
                .await;
            (dns_ok, obs, None)
        };

    if !verified {
        // Apps: CNAME to the ingress. Game servers: A record to the node they run on.
        let route_record_type = if game.is_some() { "A" } else { "CNAME" };
        let updated: OcdDomain = sqlx::query_as(
            r#"UPDATE ocd_domains
               SET last_checked_at = now(),
                   updated_at = now()
               WHERE id = $1
               RETURNING *"#,
        )
        .bind(dom.id)
        .fetch_one(&state.db)
        .await?;

        return Ok(Json(json!({
            "verified": false,
            "domain": updated,
            "detected_records": dns_observations,
            "required_records": [
                {
                    "type": "TXT",
                    "name": dom.verification_record_name,
                    "value": dom.verification_record_value
                },
                {
                    "type": route_record_type,
                    "name": dom.domain,
                    "value": expected_cname_target.clone()
                }
            ],
            "message": format!(
                "DNS verification pending for '{}'. Please add the TXT record ({} -> {}) and {} record ({} -> {}) at your DNS provider and click Verify again.",
                dom.domain, dom.verification_record_name, dom.verification_record_value, route_record_type, dom.domain, expected_cname_target
            )
        })));
    }

    let mut tx = state.db.begin().await?;

    if dom.domain_type == "custom_domain" {
        sqlx::query(
            "DELETE FROM ocd_domains
             WHERE lower(domain) = lower($1)
               AND id != $2
               AND domain_type = 'custom_domain'
               AND dns_verified = false",
        )
        .bind(&dom.domain)
        .bind(dom.id)
        .execute(&mut *tx)
        .await?;
    }

    let updated: OcdDomain = sqlx::query_as(
        r#"UPDATE ocd_domains
           SET dns_verified = true,
               tls_status = CASE WHEN routing_mode = 'game' OR (dns_verified AND tls_status = 'active') THEN 'active' ELSE 'issuing' END,
               target_port = COALESCE($3, target_port),
               routing_target = COALESCE($4, routing_target),
               srv_service = CASE WHEN routing_mode = 'game' THEN $5 ELSE srv_service END,
               cloudflare_record_id = COALESCE($2, cloudflare_record_id),
               verified_at = COALESCE(verified_at, now()),
               last_checked_at = now(),
               updated_at = now()
           WHERE id = $1
           RETURNING *"#,
    )
    .bind(dom.id)
    .bind(newly_cf_id.take())
    .bind(game.as_ref().map(|g| g.port))
    .bind(game.as_ref().map(|g| format!("{}:{}", g.ip, g.port)))
    .bind(game.as_ref().and_then(|g| g.srv_service.clone()))
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| {
        if crate::routes::storefront::orders::is_unique_violation(&e) {
            ApiError::BadRequest(format!(
                "Domain '{}' is already verified on another account.",
                dom.domain
            ))
        } else {
            ApiError::from(e)
        }
    })?;

    if payload.set_as_primary_hostname.unwrap_or(true) {
        sqlx::query(
            "UPDATE services SET hostname = $1, updated_at = now() WHERE id = $2 AND customer_id = $3",
        )
        .bind(&updated.domain)
        .bind(updated.service_id)
        .bind(auth.0.sub)
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await?;

    Ok(Json(json!({
        "verified": true,
        "domain": updated,
        "detected_records": dns_observations,
        "message": format!("Domain '{}' verified and routed to {}!", updated.domain, updated.routing_target)
    })))
}

#[utoipa::path(
    delete,
    path = "/domains/{domain_id}",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("domain_id" = Uuid, Path, description = "OCD Domain ID")),
    responses((status = 200, description = "Remove configured OCD subdomain or custom domain", body = OkResponse))
)]
pub(crate) async fn delete_ocd_domain(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(domain_id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let deleted: Option<OcdDomain> = sqlx::query_as(
        "DELETE FROM ocd_domains WHERE id = $1 AND customer_id = $2 RETURNING *",
    )
    .bind(domain_id)
    .bind(auth.0.sub)
    .fetch_optional(&state.db)
    .await?;

    let Some(dom) = deleted else {
        return Err(ApiError::NotFound("OCD domain not found".into()));
    };

    // If this was a VaultScope subdomain (`*.vaultscope.dev`), automatically delete its DNS record from Cloudflare
    if dom.domain_type == "vaultscope_subdomain" {
        let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
        let _ = engine
            .delete_cloudflare_subdomain_record(&dom.domain, dom.cloudflare_record_id.as_deref())
            .await;
    }

    // If this domain was the primary hostname on the service, revert to another verified domain or the direct node allocation
    let next_domain: Option<String> = sqlx::query_scalar(
        "SELECT domain FROM ocd_domains WHERE service_id = $1 AND dns_verified = true ORDER BY created_at ASC LIMIT 1",
    )
    .bind(dom.service_id)
    .fetch_optional(&state.db)
    .await?;

    let fallback = next_domain.unwrap_or_else(|| dom.routing_target.clone());
    sqlx::query(
        "UPDATE services SET hostname = $1, updated_at = now() WHERE id = $2 AND customer_id = $3 AND hostname = $4",
    )
    .bind(fallback)
    .bind(dom.service_id)
    .bind(auth.0.sub)
    .bind(&dom.domain)
    .execute(&state.db)
    .await?;
    by_customer(&state, &auth.0, "services", "domain_removed", dom.service_id, format!("Removed {}", dom.domain));

    Ok(Json(json!({ "ok": true })))
}

#[utoipa::path(
    post,
    path = "/domains/{domain_id}/primary",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("domain_id" = Uuid, Path, description = "OCD Domain ID")),
    responses(
        (status = 200, description = "The domain is now the address shown for its service", body = OkResponse),
        (status = 400, description = "The domain is not verified yet", body = ErrorResponse),
        (status = 404, description = "Domain not found", body = ErrorResponse)
    )
)]
pub(crate) async fn set_primary_ocd_domain(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(domain_id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let dom: OcdDomain = sqlx::query_as("SELECT * FROM ocd_domains WHERE id = $1 AND customer_id = $2")
        .bind(domain_id)
        .bind(auth.0.sub)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("OCD domain not found".into()))?;
    if !dom.dns_verified {
        return Err(ApiError::BadRequest(
            "Verify this domain's DNS first; only a working address can be the main one.".into(),
        ));
    }
    sqlx::query("UPDATE services SET hostname = $1, updated_at = now() WHERE id = $2 AND customer_id = $3")
        .bind(&dom.domain)
        .bind(dom.service_id)
        .bind(auth.0.sub)
        .execute(&state.db)
        .await?;
    by_customer(&state, &auth.0, "services", "domain_primary", dom.service_id, format!("Made {} the main address", dom.domain));
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize, Default, IntoParams)]
pub(crate) struct IngressSyncQuery {
    format: Option<String>,
    upstream_host: Option<String>,
    on_demand: Option<bool>,
    /// The ingress knows `basic_auth`. Without this, apps behind a password are left out.
    logins: Option<bool>,
}

fn validate_ingress_upstream_host(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 253
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Err(ApiError::BadRequest(
            "Invalid upstream_host parameter; only ASCII letters, digits, dots, and hyphens are allowed.".into(),
        ));
    }
    Ok(trimmed.to_string())
}

/// `login`: a name and the bcrypt hash of a password.
fn render_caddy_ingress_config<'a, I>(routes: I, upstream_host: &str, on_demand: bool) -> String
where
    I: IntoIterator<Item = (&'a str, i32, Option<(&'a str, &'a str)>)>,
{
    let mut caddy = String::from("# Auto-generated by VaultScope OCD Ingress Sync\n\n");
    for (domain, target_port, login) in routes {
        if validate_fqdn(domain).is_err() {
            continue;
        }
        let port = target_port.clamp(1, 65535);
        let tls = if on_demand { "    tls {\n        on_demand\n    }\n" } else { "" };
        // The app doesn't get to see the login, or it would take it for one of its own.
        let (ask, hide) = match login {
            Some((name, hash)) => (format!("    basic_auth {{\n        {name} {hash}\n    }}\n"), " {\n        header_up -Authorization\n    }"),
            None => (String::new(), ""),
        };
        caddy.push_str(&format!("{domain} {{\n{tls}{ask}    reverse_proxy {upstream_host}:{port}{hide}\n}}\n\n"));
    }
    caddy
}

#[derive(Deserialize, Default, IntoParams)]
pub(crate) struct TlsAskQuery {
    domain: Option<String>,
}

fn verify_sync_secret(provided: &str, expected: &str) -> bool {
    let a = provided.as_bytes();
    let b = expected.as_bytes();
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

fn extract_ingress_token_from_headers(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("x-ingress-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")))
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
}

/// Authenticated feed of verified OCD reverse-proxy routes for the Wings edge proxy (Caddy/Nginx).
/// SQL condition (on `ocd_domains d`): may this domain be routed?
/// - Custom domains need the paid Domain Add-On or a partner grant.
/// - VaultScope subdomains: all of them with the add-on or a grant; without, only the oldest ones
///   up to the free allowance (1 per OCD instance), so extras stop when the add-on lapses.
macro_rules! routable_domain_sql {
    () => {
        r#"(
             EXISTS (
                 SELECT 1 FROM ocd_domain_addons a
                 WHERE a.customer_id = d.customer_id AND LOWER(a.status) = 'active'
             )
             OR EXISTS (
                 SELECT 1 FROM partner_addon_grants g
                 JOIN services gs ON gs.id = g.service_id
                 WHERE g.customer_id = d.customer_id
                   AND g.addon_type = 'ocd_domain'
                   AND g.expires_at > now()
                   AND gs.status != 'terminated'::service_status
             )
             OR (
                 d.domain_type = 'vaultscope_subdomain'
                 AND (
                     SELECT COUNT(*) FROM ocd_domains d2
                     JOIN services s2 ON s2.id = d2.service_id
                     WHERE d2.customer_id = d.customer_id
                       AND d2.domain_type = 'vaultscope_subdomain'
                       AND s2.status != 'terminated'::service_status
                       AND (d2.created_at, d2.id) < (d.created_at, d.id)
                 ) < (
                     SELECT COUNT(*) FROM services s3
                     JOIN products p3 ON p3.id = s3.product_id
                     WHERE s3.customer_id = d.customer_id
                       AND s3.status != 'terminated'::service_status
                       AND (
                           LOWER(COALESCE(p3.category, '')) IN ('odp', 'ocd')
                           OR COALESCE(p3.provider, '') = 'ocd_engine'
                           OR (s3.ocd_template_slug IS NOT NULL AND s3.ocd_target_node_id IS NOT NULL)
                       )
                 )
             )
           )"#
    };
}

/// Requires `X-Ingress-Token` (or `Authorization: Bearer <token>`) matching `OCD_INGRESS_SYNC_TOKEN`.
#[utoipa::path(
    get,
    path = "/domains/ingress-sync",
    tag = "Storefront OCD",
    params(IngressSyncQuery),
    responses((status = 200, description = "Verified OCD reverse-proxy routes (JSON or ?format=caddy)", body = Value))
)]
pub(crate) async fn ocd_ingress_sync(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<IngressSyncQuery>,
) -> Result<Response, ApiError> {
    let Some(expected) = state.config.ocd_ingress_sync_token(Some(&state.db)).await else {
        return Err(ApiError::Unauthorized);
    };
    let Some(provided) = extract_ingress_token_from_headers(&headers) else {
        return Err(ApiError::Unauthorized);
    };
    if !verify_sync_secret(provided, &expected) {
        return Err(ApiError::Unauthorized);
    }

    #[derive(sqlx::FromRow, Serialize)]
    struct IngressRow {
        domain: String,
        service_id: Uuid,
        domain_type: String,
        target_port: i32,
        routing_target: String,
        tls_status: String,
        username: Option<String>,
        password_hash: Option<String>,
    }

    let logins = params.logins == Some(true);
    if logins {
        super::ocd_addresses::ingress_knows_logins();
    }
    // An app that should ask for a password is rather not reachable than open.
    let rows: Vec<IngressRow> = sqlx::query_as(concat!(
        r#"SELECT d.domain, d.service_id, d.domain_type, d.target_port, d.routing_target, d.tls_status, l.username, l.password_hash
           FROM ocd_domains d
           JOIN services s ON s.id = d.service_id
           LEFT JOIN service_web_logins l ON l.service_id = d.service_id
           WHERE d.dns_verified = true
             AND ($1 OR l.service_id IS NULL)
             AND d.routing_mode = 'https'
             AND s.status = 'running'::service_status
             AND "#,
        routable_domain_sql!(),
        r#"
           ORDER BY d.domain ASC"#,
    ))
    .bind(logins)
    .fetch_all(&state.db)
    .await?;

    if params
        .format
        .as_deref()
        .is_some_and(|f| f.eq_ignore_ascii_case("caddy"))
    {
        let upstream_host = match params.upstream_host.as_deref() {
            Some(raw) => validate_ingress_upstream_host(raw)?,
            None => "127.0.0.1".to_string(),
        };
        let on_demand = params.on_demand.unwrap_or(true);
        let caddy = render_caddy_ingress_config(
            rows.iter().map(|r| (r.domain.as_str(), r.target_port, r.username.as_deref().zip(r.password_hash.as_deref()))),
            &upstream_host,
            on_demand,
        );
        return Ok((
            StatusCode::OK,
            [(CONTENT_TYPE, "text/plain; charset=utf-8")],
            caddy,
        )
            .into_response());
    }

    let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
    let payload: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            let port = r.target_port.clamp(1, 65535);
            json!({
                "domain": r.domain,
                "service_id": r.service_id,
                "domain_type": r.domain_type,
                "target_port": port,
                "upstream": format!("127.0.0.1:{}", port),
                "routing_target": r.routing_target,
                "tls_status": r.tls_status,
                "login": r.username.zip(r.password_hash).map(|(username, password_hash)| json!({ "username": username, "password_hash": password_hash })),
            })
        })
        .collect();

    Ok(Json(json!({
        "subdomain_base": engine.base_domain,
        "node_fqdn": format!("fsn1.{}", engine.base_domain),
        "routes": payload,
    }))
    .into_response())
}

/// On-Demand TLS `ask` check endpoint for Caddy on the Wings edge proxy (`200` if verified, `403` otherwise).
/// Requires `OCD_INGRESS_SYNC_TOKEN` via `X-Ingress-Token` or Bearer header.
#[utoipa::path(
    get,
    path = "/domains/tls-ask",
    tag = "Storefront OCD",
    params(TlsAskQuery),
    responses((status = 200, description = "Domain permitted for On-Demand TLS", body = OkResponse))
)]
pub(crate) async fn ocd_tls_ask(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<TlsAskQuery>,
) -> Result<Json<Value>, ApiError> {
    let Some(expected) = state.config.ocd_ingress_sync_token(Some(&state.db)).await else {
        return Err(ApiError::Unauthorized);
    };
    let Some(provided) = extract_ingress_token_from_headers(&headers) else {
        return Err(ApiError::Unauthorized);
    };
    if !verify_sync_secret(provided, &expected) {
        return Err(ApiError::Unauthorized);
    }

    let domain_raw = query.domain.as_deref().unwrap_or("");
    let domain = validate_fqdn(domain_raw)?;

    let exists: Option<(Uuid,)> = sqlx::query_as(concat!(
        r#"SELECT d.id
           FROM ocd_domains d
           JOIN services s ON s.id = d.service_id
           WHERE LOWER(d.domain) = LOWER($1)
             AND d.dns_verified = true
             AND d.routing_mode = 'https'
             AND s.status = 'running'::service_status
             AND "#,
        routable_domain_sql!(),
        r#"
           LIMIT 1"#,
    ))
    .bind(&domain)
    .fetch_optional(&state.db)
    .await?;

    if exists.is_some() {
        Ok(Json(json!({ "ok": true, "domain": domain })))
    } else {
        Err(ApiError::Forbidden)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn game_template(env_schema: Value) -> OcdAppTemplate {
        let now = chrono::Utc::now();
        OcdAppTemplate {
            id: Uuid::now_v7(),
            slug: "game-fivem".to_string(),
            name: "FiveM".to_string(),
            category: "Game Servers".to_string(),
            description: String::new(),
            description_de: String::new(),
            image_repo: "ghcr.io/parkervcp/yolks".to_string(),
            default_tag: "debian".to_string(),
            default_port: 30120,
            spdx_license: "LicenseRef-Proprietary".to_string(),
            license_tier: "proprietary_game".to_string(),
            source_code_url: String::new(),
            is_first_party: false,
            allow_managed_commercial: true,
            allow_byo_vps: false,
            min_cpu_cores: rust_decimal::Decimal::new(1, 0),
            min_ram_mb: 4096,
            min_disk_gb: 25,
            env_schema,
            volumes_schema: json!([]),
            compose_template: json!({}),
            featured: false,
            created_at: now,
            updated_at: now,
            kind: "game".to_string(),
            service_form_id: None,
        }
    }

    #[test]
    fn required_game_fields_must_be_filled() {
        let t = game_template(json!([
            {"key": "FIVEM_LICENSE", "label": "Cfx.re licence key", "required": true},
            {"key": "SERVER_HOSTNAME", "label": "Server name"}
        ]));
        assert!(is_game_template(&t));
        assert!(check_required_game_env(&t, None).is_err());
        assert!(check_required_game_env(&t, Some(&json!({"FIVEM_LICENSE": "   "}))).is_err());
        assert!(check_required_game_env(&t, Some(&json!({"FIVEM_LICENSE": null}))).is_err());
        assert!(check_required_game_env(&t, Some(&json!({"FIVEM_LICENSE": "cfxk_abc"}))).is_ok());
        // Optional fields may stay empty; a template without a schema needs nothing.
        assert!(check_required_game_env(&game_template(json!(null)), None).is_ok());
    }

    #[test]
    fn test_validate_ingress_upstream_host_rejects_injection() {
        assert_eq!(validate_ingress_upstream_host("176.9.0.167").unwrap(), "176.9.0.167");
        assert_eq!(validate_ingress_upstream_host("fsn1.vaultscope.dev").unwrap(), "fsn1.vaultscope.dev");
        assert!(validate_ingress_upstream_host("").is_err());
        assert!(validate_ingress_upstream_host("127.0.0.1 {\n}").is_err());
        assert!(validate_ingress_upstream_host("176.9.0.167:8080").is_err());
    }

    #[test]
    fn test_render_caddy_ingress_config_explicit_and_ondemand_modes() {
        let explicit = render_caddy_ingress_config(
            [("vs-caddy-test.vaultscope.dev", 3005, None), ("bad domain", 3006, None), ("wiki.vaultscope.dev", 3007, Some(("team", "$2b$10$abc")))],
            "176.9.0.167",
            false,
        );
        assert!(explicit.contains("vs-caddy-test.vaultscope.dev {\n    reverse_proxy 176.9.0.167:3005\n}"));
        assert!(!explicit.contains("on_demand"));
        assert!(!explicit.contains("bad domain"));
        assert!(explicit.contains(
            "wiki.vaultscope.dev {\n    basic_auth {\n        team $2b$10$abc\n    }\n    reverse_proxy 176.9.0.167:3007 {\n        header_up -Authorization\n    }\n}"
        ));

        let on_demand = render_caddy_ingress_config([("app.vaultscope.dev", 3008, None)], "127.0.0.1", true);
        assert!(on_demand.contains("on_demand"));
        assert!(on_demand.contains("reverse_proxy 127.0.0.1:3008"));
    }

    #[test]
    fn test_ocd_spec_enforcement_and_env_key_guardrails() {
        let now = chrono::Utc::now();
        let starter_prod = Product {
            id: Uuid::now_v7(),
            name: "OCD Container Starter".to_string(),
            category: "odp".to_string(),
            provider: "ocd_engine".to_string(),
            target: "ocd-starter".to_string(),
            specs: json!({
                "cpu": "1 vCPU (Shared)",
                "cpu_cores": 1,
                "ram": "1 GB RAM (Shared)",
                "ram_mb": 1024,
                "disk": "15 GB Enterprise HDD",
                "disk_gb": 15
            }),
            cost: rust_decimal::Decimal::ZERO,
            price: rust_decimal::Decimal::new(249, 2),
            setup_fee: rust_decimal::Decimal::ZERO,
            stock: -1,
            user_limit: 0,
            billing_cycle: vaultscope_db::models::BillingCycle::Monthly,
            hidden: false,
            service_form_id: None,
            trial_days: None,
            trial_quota_gb: None,
            quota_gb: Some(15),
            created_at: now,
            updated_at: now,
        };
        let heavy_app = OcdAppTemplate {
            id: Uuid::now_v7(),
            slug: "postgres-ha".to_string(),
            name: "PostgreSQL HA".to_string(),
            category: "Database".to_string(),
            description: String::new(),
            description_de: String::new(),
            image_repo: "postgres".to_string(),
            default_tag: "16".to_string(),
            default_port: 5432,
            spdx_license: "PostgreSQL".to_string(),
            license_tier: "osi_permissive".to_string(),
            source_code_url: "https://github.com/postgres/postgres".to_string(),
            is_first_party: false,
            allow_managed_commercial: true,
            allow_byo_vps: true,
            min_cpu_cores: rust_decimal::Decimal::new(2, 0),
            min_ram_mb: 4096,
            min_disk_gb: 40,
            env_schema: json!([]),
            volumes_schema: json!([]),
            compose_template: json!({}),
            featured: true,
            created_at: now,
            updated_at: now,
            kind: "app".to_string(),
            service_form_id: None,
        };
        assert!(check_product_specs_meet_ocd_template(&starter_prod, &heavy_app).is_err());

        let mut pro_prod = starter_prod.clone();
        pro_prod.name = "OCD Container Pro Stack".to_string();
        pro_prod.specs = json!({ "cpu_cores": 4, "ram_mb": 8192, "disk_gb": 100 });
        pro_prod.quota_gb = Some(100);
        assert!(check_product_specs_meet_ocd_template(&pro_prod, &heavy_app).is_ok());

        // A game's disk minimum is a floor the connector applies, not a plan requirement:
        // a 65 GB game runs on a 4 GB plan with 25 GB, but RAM and CPU still count.
        let mut big_game = game_template(json!([]));
        big_game.min_ram_mb = 2048;
        big_game.min_cpu_cores = rust_decimal::Decimal::new(1, 0);
        big_game.min_disk_gb = 65;
        let mut game_plan = starter_prod.clone();
        game_plan.category = "gameserver".to_string();
        game_plan.specs = json!({ "cpu_cores": 2, "ram_mb": 4096, "disk_gb": 25 });
        game_plan.quota_gb = Some(25);
        assert!(check_product_specs_meet_ocd_template(&game_plan, &big_game).is_ok());
        big_game.min_ram_mb = 10240;
        assert!(check_product_specs_meet_ocd_template(&game_plan, &big_game).is_err());

        // A reserved key the app's own catalog entry lists is dropped, not a failed order
        // (filebrowser/gitea listed OCD_APP_SLUG and could not be ordered); others are refused.
        let mut listed = heavy_app.clone();
        listed.env_schema = json!([{ "key": "OCD_APP_SLUG", "default": "filebrowser" }, { "key": "FB_BASEURL", "default": "" }]);
        let env = json!({ "OCD_APP_SLUG": "filebrowser", "FB_BASEURL": "/files" });
        let out = sanitize_ocd_order_env(Some(&env), Some(&listed), false).expect("order goes through");
        assert!(!out.contains_key("OCD_APP_SLUG"));
        assert_eq!(out.get("FB_BASEURL"), Some(&json!("/files")));
        let sneaky = json!({ "APP_IMAGE": "evil/image:latest" });
        assert!(sanitize_ocd_order_env(Some(&sneaky), Some(&listed), false).is_err());

        assert!(is_disallowed_ocd_env_key("OCD_APP_SLUG"));
        assert!(is_disallowed_ocd_env_key("APP_IMAGE"));
        assert!(is_disallowed_ocd_env_key("STARTUP_COMMAND"));
        assert!(is_disallowed_ocd_env_key("LD_PRELOAD"));
        assert!(is_disallowed_ocd_env_key("P_SERVER_UUID"));
        assert!(is_disallowed_ocd_env_key("VAULTSCOPE_SECRET"));
        assert!(is_disallowed_ocd_env_key("BAD KEY"));
        assert!(!is_disallowed_ocd_env_key("POSTGRES_PASSWORD"));
    }

    #[test]
    fn test_resolve_verified_ocd_target_port_blocks_arbitrary_ports() {
        assert_eq!(resolve_verified_ocd_target_port(&[3005], None).unwrap(), 3005);
        assert_eq!(resolve_verified_ocd_target_port(&[3005, 3006], Some(3006)).unwrap(), 3006);
        // Reject unallocated / privileged / cross-tenant ports
        assert!(resolve_verified_ocd_target_port(&[3005], Some(2019)).is_err());
        assert!(resolve_verified_ocd_target_port(&[3005], Some(8080)).is_err());
        assert!(resolve_verified_ocd_target_port(&[3005], Some(22)).is_err());
        // Reject when no non-privileged allocated port exists
        assert!(resolve_verified_ocd_target_port(&[], None).is_err());
        assert!(resolve_verified_ocd_target_port(&[80, 443], Some(80)).is_err());
    }

    #[test]
    fn live_pelican_ports_override_stale_stored_db_ports() {
        let authoritative = select_authoritative_ocd_ports(Some(vec![4012]), vec![3005]);
        assert_eq!(authoritative, vec![4012]);
        assert_eq!(
            resolve_verified_ocd_target_port(&authoritative, Some(4012)).unwrap(),
            4012
        );
        assert!(resolve_verified_ocd_target_port(&authoritative, Some(3005)).is_err());

        // Empty authoritative live result also rejects stale stored DB port
        let empty_live = select_authoritative_ocd_ports(Some(vec![]), vec![3005]);
        assert!(resolve_verified_ocd_target_port(&empty_live, Some(3005)).is_err());

        // Only when live Pelican wasn't queried does stored DB list serve as fallback
        let fallback = select_authoritative_ocd_ports(None, vec![3005]);
        assert_eq!(
            resolve_verified_ocd_target_port(&fallback, Some(3005)).unwrap(),
            3005
        );
    }
}
