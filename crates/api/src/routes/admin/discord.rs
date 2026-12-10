//! CAMOS: Discord roles (status, linked-role setup, resync, partner switch per customer).
//! The settings themselves (discord_*) are edited through /admin/settings.

use axum::extract::{Path, State};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::auth::AuthAdmin;
use crate::discord_roles::{self, is_snowflake, DiscordConfig, RoleState, SyncSummary, METADATA_FIELDS};
use crate::error::ApiError;
use crate::openapi::ErrorResponse;
use crate::state::AppState;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(status))
        .routes(routes!(register_metadata))
        .routes(routes!(check_setup))
        .routes(routes!(sync_all))
        .routes(routes!(customer_discord))
        .routes(routes!(set_partner))
        .routes(routes!(unlink_customer))
}

#[derive(Serialize, ToSchema)]
pub(crate) struct LinkedRoleField {
    key: String,
    name: String,
    description: String,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct DiscordAdminStatus {
    enabled: bool,
    /// Customers can link (enabled + application ID + client secret).
    oauth_ready: bool,
    /// The bot can give roles (bot token + server ID).
    bot_ready: bool,
    client_id_set: bool,
    client_secret_set: bool,
    bot_token_set: bool,
    guild_id_valid: bool,
    partner_role_id_valid: bool,
    verified_customer_role_id_valid: bool,
    metadata_registered_at: Option<String>,
    /// Enter in the Discord Developer Portal → OAuth2 → Redirects.
    redirect_uri: String,
    /// Enter in the Developer Portal → General Information → Linked Roles Verification URL.
    verification_url: String,
    linked_customers: i64,
    failing_links: i64,
    fields: Vec<LinkedRoleField>,
}

#[utoipa::path(
    get,
    path = "/",
    tag = "Admin Discord",
    security(("bearer_auth" = [])),
    responses((status = 200, description = "Discord roles setup and health", body = DiscordAdminStatus))
)]
pub(crate) async fn status(auth: AuthAdmin, State(state): State<AppState>) -> Result<Json<DiscordAdminStatus>, ApiError> {
    crate::require_permission!(auth, state, "settings.manage");
    let c = DiscordConfig::load(&state).await;
    let (linked, failing): (i64, i64) =
        sqlx::query_as("SELECT COUNT(*), COUNT(*) FILTER (WHERE last_error IS NOT NULL) FROM discord_links")
            .fetch_one(&state.db)
            .await?;
    Ok(Json(DiscordAdminStatus {
        enabled: c.enabled,
        oauth_ready: c.oauth_ready(),
        bot_ready: c.bot_ready(),
        client_id_set: is_snowflake(&c.client_id),
        client_secret_set: !c.client_secret.is_empty(),
        bot_token_set: !c.bot_token.is_empty(),
        guild_id_valid: is_snowflake(&c.guild_id),
        partner_role_id_valid: is_snowflake(&c.partner_role_id),
        verified_customer_role_id_valid: is_snowflake(&c.verified_role_id),
        metadata_registered_at: c.metadata_registered_at.clone(),
        redirect_uri: DiscordConfig::redirect_uri(&state),
        verification_url: DiscordConfig::verification_url(&state),
        linked_customers: linked,
        failing_links: failing,
        fields: METADATA_FIELDS
            .iter()
            .map(|(k, n, d, _, _)| LinkedRoleField { key: k.to_string(), name: n.to_string(), description: d.to_string() })
            .collect(),
    }))
}

#[utoipa::path(
    post,
    path = "/register-metadata",
    tag = "Admin Discord",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    responses(
        (status = 200, description = "Linked-role fields registered on the Discord application"),
        (status = 400, description = "Not configured or rejected by Discord", body = ErrorResponse)
    )
)]
pub(crate) async fn register_metadata(auth: AuthAdmin, State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    crate::require_permission!(auth, state, "settings.manage");
    let c = DiscordConfig::load(&state).await;
    let now = discord_roles::register_and_record(&state, &c).await.map_err(ApiError::BadRequest)?;
    Ok(Json(json!({ "ok": true, "registered_at": now })))
}

#[derive(Serialize, ToSchema)]
pub(crate) struct SetupCheckResult {
    ok: bool,
    checks: Vec<discord_roles::SetupCheck>,
}

#[utoipa::path(
    post,
    path = "/check",
    tag = "Admin Discord",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    responses((status = 200, description = "Each setup step checked against Discord", body = SetupCheckResult))
)]
pub(crate) async fn check_setup(auth: AuthAdmin, State(state): State<AppState>) -> Result<Json<SetupCheckResult>, ApiError> {
    crate::require_permission!(auth, state, "settings.manage");
    let checks = discord_roles::check_setup(&state).await;
    Ok(Json(SetupCheckResult { ok: checks.iter().all(|c| c.ok), checks }))
}

#[utoipa::path(
    post,
    path = "/sync",
    tag = "Admin Discord",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    responses((status = 200, description = "Every linked customer re-sent to Discord", body = SyncSummary))
)]
pub(crate) async fn sync_all(auth: AuthAdmin, State(state): State<AppState>) -> Result<Json<SyncSummary>, ApiError> {
    crate::require_permission!(auth, state, "settings.manage");
    Ok(Json(discord_roles::sync_all(&state, true).await))
}

#[derive(Serialize, ToSchema)]
pub(crate) struct CustomerDiscordLink {
    discord_user_id: String,
    discord_username: String,
    linked_at: DateTime<Utc>,
    last_synced_at: Option<DateTime<Utc>>,
    last_error: Option<String>,
    synced: Option<RoleState>,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct CustomerDiscord {
    is_partner: bool,
    link: Option<CustomerDiscordLink>,
    /// What VaultScope would send now.
    current: RoleState,
}

async fn load_customer_discord(state: &AppState, id: Uuid) -> Result<CustomerDiscord, ApiError> {
    let is_partner: bool = sqlx::query_scalar("SELECT is_partner FROM customers WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("customer not found".into()))?;
    let link = discord_roles::get_link(&state.db, id).await?.map(|l| CustomerDiscordLink {
        discord_user_id: l.discord_user_id,
        discord_username: l.discord_username,
        linked_at: l.created_at,
        last_synced_at: l.last_synced_at,
        last_error: l.last_error,
        synced: l.synced_state.and_then(|v| serde_json::from_value(v).ok()),
    });
    let current = discord_roles::desired_state(&state.db, id).await?;
    Ok(CustomerDiscord { is_partner, link, current })
}

#[utoipa::path(
    get,
    path = "/customers/{id}",
    tag = "Admin Discord",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Customer ID")),
    responses((status = 200, description = "Partner flag and Discord link", body = CustomerDiscord))
)]
pub(crate) async fn customer_discord(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<CustomerDiscord>, ApiError> {
    crate::require_permission!(auth, state, "customers.view");
    Ok(Json(load_customer_discord(&state, id).await?))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct SetPartnerPayload {
    is_partner: bool,
}

#[utoipa::path(
    put,
    path = "/customers/{id}/partner",
    tag = "Admin Discord",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Customer ID")),
    request_body = SetPartnerPayload,
    responses((status = 200, description = "Partner flag saved; Discord updated", body = CustomerDiscord))
)]
pub(crate) async fn set_partner(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<SetPartnerPayload>,
) -> Result<Json<CustomerDiscord>, ApiError> {
    crate::require_permission!(auth, state, "customers.edit");
    let updated = sqlx::query("UPDATE customers SET is_partner = $2, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(payload.is_partner)
        .execute(&state.db)
        .await?;
    if updated.rows_affected() == 0 {
        return Err(ApiError::NotFound("customer not found".into()));
    }
    crate::activity::spawn_record(
        state.db.clone(),
        Some(auth.0.sub),
        vaultscope_db::models::ActorType::Staff,
        auth.0.email.clone(),
        "customer".to_string(),
        "partner_flag_changed".to_string(),
        id.to_string(),
        format!("Partner role {}", if payload.is_partner { "granted" } else { "removed" }),
    );
    // Waits for Discord so staff see the result (errors are recorded on the link).
    let _ = discord_roles::sync_customer(&state, id, false).await;
    Ok(Json(load_customer_discord(&state, id).await?))
}

#[utoipa::path(
    delete,
    path = "/customers/{id}/link",
    tag = "Admin Discord",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Customer ID")),
    responses((status = 200, description = "Discord link removed", body = CustomerDiscord))
)]
pub(crate) async fn unlink_customer(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<CustomerDiscord>, ApiError> {
    crate::require_permission!(auth, state, "customers.edit");
    if discord_roles::unlink(&state, id).await? {
        crate::activity::spawn_record(
            state.db.clone(),
            Some(auth.0.sub),
            vaultscope_db::models::ActorType::Staff,
            auth.0.email.clone(),
            "customer".to_string(),
            "discord_unlinked".to_string(),
            id.to_string(),
            "Discord account unlinked by staff".to_string(),
        );
    }
    Ok(Json(load_customer_discord(&state, id).await?))
}
