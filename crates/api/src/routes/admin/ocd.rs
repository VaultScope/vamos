use axum::extract::{Path, State};
use axum::Json;
use rust_decimal::Decimal;
use serde::Deserialize;
use serde_json::{json, Value};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::auth::AuthAdmin;
use crate::error::ApiError;
use crate::openapi::OkResponse;
use crate::state::AppState;
use vaultscope_connectors::ocd_engine::{
    evaluate_spdx_license_compliance_with_grant, sanitize_compose_identifier,
};
use vaultscope_db::models::OcdAppTemplate;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_templates, create_template))
        .routes(routes!(update_template, delete_template))
        .routes(routes!(verify_license))
        .routes(routes!(pelican_status))
        .routes(routes!(pelican_import_egg))
}

#[utoipa::path(
    get,
    path = "/templates",
    tag = "Admin OCD",
    security(("bearer_auth" = [])),
    responses((status = 200, description = "List all OCD Docker App Store templates", body = Vec<OcdAppTemplate>))
)]
pub(crate) async fn list_templates(
    auth: AuthAdmin,
    State(state): State<AppState>,
) -> Result<Json<Vec<OcdAppTemplate>>, ApiError> {
    crate::require_permission!(auth, state, "products.view");
    let list: Vec<OcdAppTemplate> =
        sqlx::query_as("SELECT * FROM ocd_app_templates ORDER BY featured DESC, name ASC")
            .fetch_all(&state.db)
            .await?;
    Ok(Json(list))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct LicenseCheckRequest {
    spdx_license: String,
    #[serde(default)]
    is_first_party: bool,
    #[serde(default)]
    commercial_license_grant: bool,
    #[serde(default)]
    source_code_url: String,
}

#[utoipa::path(
    post,
    path = "/verify-license",
    tag = "Admin OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    request_body = LicenseCheckRequest,
    responses((status = 200, description = "SPDX license compliance verdict", body = Value))
)]
pub(crate) async fn verify_license(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Json(payload): Json<LicenseCheckRequest>,
) -> Result<Json<Value>, ApiError> {
    crate::require_permission!(auth, state, "products.view");
    match evaluate_spdx_license_compliance_with_grant(
        &payload.spdx_license,
        payload.is_first_party,
        payload.commercial_license_grant,
        &payload.source_code_url,
    ) {
        Ok(verdict) => Ok(Json(serde_json::to_value(verdict).unwrap_or_else(|_| json!({})))),
        Err(reason) => Err(ApiError::BadRequest(reason)),
    }
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct UpsertOcdTemplatePayload {
    slug: Option<String>,
    name: String,
    category: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    description_de: String,
    image_repo: String,
    default_tag: String,
    #[serde(default = "default_port")]
    default_port: i32,
    spdx_license: String,
    #[serde(default)]
    source_code_url: String,
    #[serde(default)]
    is_first_party: bool,
    #[serde(default)]
    commercial_license_grant: bool,
    #[serde(default)]
    allow_managed_commercial: Option<bool>,
    #[serde(default)]
    allow_byo_vps: Option<bool>,
    #[serde(default)]
    min_cpu_cores: Option<Decimal>,
    #[serde(default)]
    min_ram_mb: Option<i32>,
    #[serde(default)]
    min_disk_gb: Option<i32>,
    #[serde(default)]
    env_schema: Option<Value>,
    #[serde(default)]
    volumes_schema: Option<Value>,
    #[serde(default)]
    featured: Option<bool>,
}

fn default_port() -> i32 {
    80
}

fn validate_optional_source_url(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.len() > 500
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
        || (!trimmed.starts_with("https://") && !trimmed.starts_with("http://"))
    {
        return Err(ApiError::BadRequest(
            "source_code_url must be a valid http:// or https:// URL without whitespace".into(),
        ));
    }
    Ok(trimmed.to_string())
}

#[utoipa::path(
    post,
    path = "/templates",
    tag = "Admin OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    request_body = UpsertOcdTemplatePayload,
    responses((status = 200, description = "OCD App Store template created", body = OcdAppTemplate))
)]
pub(crate) async fn create_template(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Json(payload): Json<UpsertOcdTemplatePayload>,
) -> Result<Json<OcdAppTemplate>, ApiError> {
    crate::require_permission!(auth, state, "products.create");

    let source_url = validate_optional_source_url(&payload.source_code_url)?;

    let verdict = evaluate_spdx_license_compliance_with_grant(
        &payload.spdx_license,
        payload.is_first_party,
        payload.commercial_license_grant,
        &source_url,
    )
    .map_err(ApiError::BadRequest)?;

    if payload.allow_managed_commercial == Some(true) && !verdict.allow_managed_commercial {
        return Err(ApiError::BadRequest(verdict.compliance_note));
    }

    let slug = sanitize_compose_identifier(
        payload.slug.as_deref().unwrap_or(&payload.name),
        "ocd-template",
    );
    let allow_managed = payload
        .allow_managed_commercial
        .unwrap_or(verdict.allow_managed_commercial)
        && verdict.allow_managed_commercial;

    let tpl: OcdAppTemplate = sqlx::query_as(
        r#"INSERT INTO ocd_app_templates (
               slug, name, category, description, description_de, image_repo, default_tag, default_port,
               spdx_license, license_tier, source_code_url, is_first_party,
               allow_managed_commercial, allow_byo_vps, min_cpu_cores, min_ram_mb, min_disk_gb,
               env_schema, volumes_schema, featured
           )
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20)
           RETURNING *"#,
    )
    .bind(&slug)
    .bind(payload.name.trim())
    .bind(payload.category.trim())
    .bind(payload.description.trim())
    .bind(payload.description_de.trim())
    .bind(payload.image_repo.trim())
    .bind(payload.default_tag.trim())
    .bind(payload.default_port.clamp(1, 65535))
    .bind(&verdict.spdx_license)
    .bind(&verdict.license_tier)
    .bind(&source_url)
    .bind(payload.is_first_party)
    .bind(allow_managed)
    .bind(payload.allow_byo_vps.unwrap_or(verdict.allow_byo_vps))
    .bind(payload.min_cpu_cores.unwrap_or_else(|| Decimal::new(1, 0)))
    .bind(payload.min_ram_mb.unwrap_or(1024))
    .bind(payload.min_disk_gb.unwrap_or(10))
    .bind(payload.env_schema.unwrap_or_else(|| json!([])))
    .bind(payload.volumes_schema.unwrap_or_else(|| json!([])))
    .bind(payload.featured.unwrap_or(true))
    .fetch_one(&state.db)
    .await?;

    Ok(Json(tpl))
}

#[utoipa::path(
    put,
    path = "/templates/{id}",
    tag = "Admin OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Template ID")),
    request_body = UpsertOcdTemplatePayload,
    responses((status = 200, description = "OCD App Store template updated", body = OcdAppTemplate))
)]
pub(crate) async fn update_template(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<UpsertOcdTemplatePayload>,
) -> Result<Json<OcdAppTemplate>, ApiError> {
    crate::require_permission!(auth, state, "products.edit");

    let source_url = validate_optional_source_url(&payload.source_code_url)?;

    let verdict = evaluate_spdx_license_compliance_with_grant(
        &payload.spdx_license,
        payload.is_first_party,
        payload.commercial_license_grant,
        &source_url,
    )
    .map_err(ApiError::BadRequest)?;

    if payload.allow_managed_commercial == Some(true) && !verdict.allow_managed_commercial {
        return Err(ApiError::BadRequest(verdict.compliance_note));
    }

    let allow_managed = payload
        .allow_managed_commercial
        .unwrap_or(verdict.allow_managed_commercial)
        && verdict.allow_managed_commercial;

    let tpl: OcdAppTemplate = sqlx::query_as(
        r#"UPDATE ocd_app_templates
           SET name = $1,
               category = $2,
               description = $3,
               description_de = $4,
               image_repo = $5,
               default_tag = $6,
               default_port = $7,
               spdx_license = $8,
               license_tier = $9,
               source_code_url = $10,
               is_first_party = $11,
               allow_managed_commercial = $12,
               allow_byo_vps = $13,
               min_cpu_cores = COALESCE($14, min_cpu_cores),
               min_ram_mb = COALESCE($15, min_ram_mb),
               min_disk_gb = COALESCE($16, min_disk_gb),
               env_schema = COALESCE($17, env_schema),
               volumes_schema = COALESCE($18, volumes_schema),
               featured = COALESCE($19, featured),
               updated_at = now()
           WHERE id = $20
           RETURNING *"#,
    )
    .bind(payload.name.trim())
    .bind(payload.category.trim())
    .bind(payload.description.trim())
    .bind(payload.description_de.trim())
    .bind(payload.image_repo.trim())
    .bind(payload.default_tag.trim())
    .bind(payload.default_port.clamp(1, 65535))
    .bind(&verdict.spdx_license)
    .bind(&verdict.license_tier)
    .bind(&source_url)
    .bind(payload.is_first_party)
    .bind(allow_managed)
    .bind(payload.allow_byo_vps.unwrap_or(verdict.allow_byo_vps))
    .bind(payload.min_cpu_cores)
    .bind(payload.min_ram_mb)
    .bind(payload.min_disk_gb)
    .bind(payload.env_schema)
    .bind(payload.volumes_schema)
    .bind(payload.featured)
    .bind(id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::NotFound("OCD template not found".into()))?;

    Ok(Json(tpl))
}

#[utoipa::path(
    delete,
    path = "/templates/{id}",
    tag = "Admin OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Template ID")),
    responses((status = 200, description = "OCD template deleted", body = OkResponse))
)]
pub(crate) async fn delete_template(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    crate::require_permission!(auth, state, "products.delete");
    let res = sqlx::query("DELETE FROM ocd_app_templates WHERE id = $1")
        .bind(id)
        .execute(&state.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::NotFound("OCD template not found".into()));
    }
    Ok(Json(json!({ "ok": true })))
}

#[utoipa::path(
    get,
    path = "/pelican/status",
    tag = "Admin OCD",
    security(("bearer_auth" = [])),
    responses((status = 200, description = "Live Pelican Application API status (nodes, eggs, database hosts, servers) on ocd.vaultscope.de", body = Value))
)]
pub(crate) async fn pelican_status(
    auth: AuthAdmin,
    State(state): State<AppState>,
) -> Result<Json<Value>, ApiError> {
    crate::require_permission!(auth, state, "products.view");
    let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
    if !engine.is_live_pelican() {
        return Ok(Json(json!({
            "configured": false,
            "connected": false,
            "pelican_url": engine.pelican_url,
            "default_egg_id": engine.default_egg_id,
            "default_node_id": engine.default_node_id,
            "message": "Pelican Application API Bearer token is not configured yet. Add PELICAN_APP_API_KEY in .env or configure it in CAMOS Global Settings.",
        })));
    }

    let nodes = engine.list_nodes().await;
    let eggs = engine.list_eggs().await;
    let db_hosts = engine.list_database_hosts().await;
    let servers = engine.list_servers(None).await;

    match nodes {
        Ok(node_list) => {
            let egg_list = eggs.unwrap_or_default();
            let db_host_list = db_hosts.unwrap_or_default();
            let srv_list = servers.unwrap_or_default();
            Ok(Json(json!({
                "configured": true,
                "connected": true,
                "pelican_url": engine.pelican_url,
                "default_egg_id": engine.default_egg_id,
                "default_node_id": engine.default_node_id,
                "nodes_count": node_list.len(),
                "nodes": node_list,
                "eggs_count": egg_list.len(),
                "eggs": egg_list,
                "database_hosts_count": db_host_list.len(),
                "database_hosts": db_host_list,
                "servers_count": srv_list.len(),
            })))
        }
        Err(e) => Ok(Json(json!({
            "configured": true,
            "connected": false,
            "pelican_url": engine.pelican_url,
            "default_egg_id": engine.default_egg_id,
            "default_node_id": engine.default_node_id,
            "error": e.to_string(),
        }))),
    }
}

#[utoipa::path(
    post,
    path = "/pelican/eggs/import",
    tag = "Admin OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    request_body = Value,
    responses((status = 200, description = "Import an Egg into Pelican Panel via POST /api/application/eggs/import", body = Value))
)]
pub(crate) async fn pelican_import_egg(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Json(payload): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    crate::require_permission!(auth, state, "products.create");
    let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
    if !engine.is_live_pelican() {
        return Err(ApiError::BadRequest(
            "Pelican Application API Bearer token is not configured.".into(),
        ));
    }
    let imported = engine
        .import_egg(&payload)
        .await
        .map_err(|e| ApiError::BadRequest(format!("Pelican Egg import failed: {e}")))?;
    Ok(Json(serde_json::to_value(imported).unwrap_or_else(|_| json!({}))))
}
