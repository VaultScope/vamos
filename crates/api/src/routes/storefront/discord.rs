//! Linking a customer's Discord account (roles for customers and partners).

use axum::extract::State;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::auth::AuthCustomer;
use crate::discord_roles::{self, DiscordConfig, RoleState};
use crate::error::ApiError;
use crate::openapi::ErrorResponse;
use crate::state::AppState;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(get_status, unlink))
        .routes(routes!(start_link))
        .routes(routes!(complete_link))
}

#[derive(Serialize, ToSchema)]
pub(crate) struct DiscordLinkInfo {
    discord_username: String,
    linked_at: DateTime<Utc>,
    last_synced_at: Option<DateTime<Utc>>,
    /// Set when the last update to Discord failed (for example: not on the server yet).
    last_error: Option<String>,
    /// What Discord currently knows (counts per category and roles), once synced.
    synced: Option<RoleState>,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct DiscordStatus {
    /// Linking is set up and switched on.
    available: bool,
    link: Option<DiscordLinkInfo>,
}

#[utoipa::path(
    get,
    path = "/",
    tag = "Storefront Discord",
    security(("bearer_auth" = [])),
    responses((status = 200, description = "Discord link status", body = DiscordStatus))
)]
pub(crate) async fn get_status(auth: AuthCustomer, State(state): State<AppState>) -> Result<Json<DiscordStatus>, ApiError> {
    let cfg = DiscordConfig::load(&state).await;
    let link = discord_roles::get_link(&state.db, auth.0.sub).await?.map(|l| DiscordLinkInfo {
        discord_username: l.discord_username,
        linked_at: l.created_at,
        last_synced_at: l.last_synced_at,
        last_error: l.last_error,
        synced: l.synced_state.and_then(|v| serde_json::from_value(v).ok()),
    });
    Ok(Json(DiscordStatus { available: cfg.oauth_ready(), link }))
}

#[derive(Serialize, ToSchema)]
pub(crate) struct DiscordLinkStart {
    /// Send the browser here; Discord returns to /dashboard/discord/callback.
    url: String,
}

#[utoipa::path(
    post,
    path = "/link",
    tag = "Storefront Discord",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    responses(
        (status = 200, description = "Discord authorization URL", body = DiscordLinkStart),
        (status = 400, description = "Linking not available", body = ErrorResponse)
    )
)]
pub(crate) async fn start_link(auth: AuthCustomer, State(state): State<AppState>) -> Result<Json<DiscordLinkStart>, ApiError> {
    let url = discord_roles::start_link(&state, auth.0.sub).await?;
    Ok(Json(DiscordLinkStart { url }))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct CompleteLinkPayload {
    code: String,
    state: String,
}

#[utoipa::path(
    post,
    path = "/link/complete",
    tag = "Storefront Discord",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    request_body = CompleteLinkPayload,
    responses(
        (status = 200, description = "Linked", body = DiscordStatus),
        (status = 400, description = "Expired or rejected", body = ErrorResponse)
    )
)]
pub(crate) async fn complete_link(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Json(payload): Json<CompleteLinkPayload>,
) -> Result<Json<DiscordStatus>, ApiError> {
    discord_roles::complete_link(&state, auth.0.sub, &payload.code, &payload.state).await?;
    crate::activity::by_customer(&state, &auth.0, "account", "discord_linked", "Discord", "Connected a Discord account");
    get_status(auth, State(state)).await
}

#[utoipa::path(
    delete,
    path = "/",
    tag = "Storefront Discord",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    responses((status = 200, description = "Unlinked", body = DiscordStatus))
)]
pub(crate) async fn unlink(auth: AuthCustomer, State(state): State<AppState>) -> Result<Json<DiscordStatus>, ApiError> {
    discord_roles::unlink(&state, auth.0.sub).await?;
    crate::activity::by_customer(&state, &auth.0, "account", "discord_unlinked", "Discord", "Disconnected the Discord account");
    get_status(auth, State(state)).await
}
