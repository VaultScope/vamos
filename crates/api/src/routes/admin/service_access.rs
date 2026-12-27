//! What staff enters by hand at a server: its number at the data center, and the login of its
//! remote console.

use axum::extract::{Path, State};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;
use vaultscope_db::models::{ActorType, Service, ServiceStatus};

use crate::auth::AuthAdmin;
use crate::error::ApiError;
use crate::openapi::{ErrorResponse, OkResponse};
use crate::routes::storefront::services::get_service_provider;
use crate::servers;
use crate::state::AppState;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(get_link, set_link)).routes(routes!(set_remote_access, delete_remote_access))
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ServerLink {
    /// `hetzner_cloud`, `hetzner_robot`, `reliablesite`, ...
    provider: String,
    /// The server's number at the data center.
    resource_id: String,
    remote_access: Option<StoredAccess>,
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct StoredAccess {
    address: String,
    username: String,
    /// The password itself is only shown by `POST /{id}/ipmi`.
    has_password: bool,
    note: Option<String>,
    updated_at: DateTime<Utc>,
}

async fn service(state: &AppState, id: Uuid) -> Result<Service, ApiError> {
    sqlx::query_as("SELECT * FROM services WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("Service not found".into()))
}

fn log(state: &AppState, auth: &AuthAdmin, service: &Service, action: &str, detail: String) {
    crate::activity::spawn_record(
        state.db.clone(),
        Some(auth.0.sub),
        ActorType::Staff,
        auth.0.email.clone(),
        "services".into(),
        action.into(),
        service.id.to_string(),
        detail,
    );
}

/// The number of a server at the data center, and whether its remote access is set up.
#[utoipa::path(
    get,
    path = "/{id}/server",
    tag = "Admin Services",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses(
        (status = 200, description = "How the server is connected", body = ServerLink),
        (status = 403, description = "Insufficient permissions", body = ErrorResponse),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub(crate) async fn get_link(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<ServerLink>, ApiError> {
    crate::require_permission!(auth, state, "services.view");
    let service = service(&state, id).await?;
    let remote_access = servers::remote_access(&state, id).await?.map(|a| StoredAccess {
        address: a.address,
        username: a.username,
        has_password: a.password.is_some(),
        note: a.note,
        updated_at: a.updated_at,
    });
    Ok(Json(ServerLink {
        provider: get_service_provider(&state.db, &service).await,
        resource_id: service.provider_resource_id,
        remote_access,
    }))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct NewLink {
    /// For Hetzner the server number. Empty = not connected.
    resource_id: String,
}

/// Connects a service with a server that was ordered by hand.
#[utoipa::path(
    put,
    path = "/{id}/server",
    tag = "Admin Services",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = NewLink,
    responses(
        (status = 200, description = "Saved", body = OkResponse),
        (status = 400, description = "Not a server number, or it belongs to another service", body = ErrorResponse),
        (status = 403, description = "Insufficient permissions", body = ErrorResponse),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub(crate) async fn set_link(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<NewLink>,
) -> Result<Json<OkResponse>, ApiError> {
    crate::require_permission!(auth, state, "services.manage");
    let service = service(&state, id).await?;
    if service.status == ServiceStatus::Terminated {
        return Err(ApiError::BadRequest("This service has ended.".into()));
    }
    let provider = get_service_provider(&state.db, &service).await;
    let number = payload.resource_id.trim();
    let ok = match provider.as_str() {
        "hetzner_cloud" | "hetzner_robot" => number.len() <= 12 && number.bytes().all(|b| b.is_ascii_digit()),
        "reliablesite" => number.len() <= 64 && number.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
        _ => return Err(ApiError::BadRequest("Only VPS and dedicated servers can be connected by hand.".into())),
    };
    if !ok {
        return Err(ApiError::BadRequest("That isn't a server number of this provider.".into()));
    }
    if !number.is_empty() {
        // Two services on one server would let one customer restart and wipe the other's.
        let taken: Option<String> = sqlx::query_scalar(
            "SELECT s.name FROM services s JOIN products p ON p.id = s.product_id
             WHERE s.id <> $1 AND s.provider_resource_id = $2 AND p.provider = $3 AND s.status <> 'terminated'::service_status
             LIMIT 1",
        )
        .bind(id)
        .bind(number)
        .bind(&provider)
        .fetch_optional(&state.db)
        .await?;
        if let Some(name) = taken {
            return Err(ApiError::BadRequest(format!("This server already belongs to the service \"{name}\".")));
        }
    }
    sqlx::query("UPDATE services SET provider_resource_id = $1, updated_at = now() WHERE id = $2")
        .bind(number)
        .bind(id)
        .execute(&state.db)
        .await?;
    servers::touched(&service);
    let detail = format!("Server number of \"{}\": \"{number}\", before \"{}\"", service.name, service.provider_resource_id);
    log(&state, &auth, &service, "server_connected", detail);
    Ok(Json(OkResponse { ok: true }))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct NewRemoteAccess {
    /// Where the console opens in the browser: `https://...`
    address: String,
    username: String,
    /// Left out or empty = the stored one stays.
    password: Option<String>,
    /// Shown to the customer, for example that a VPN is needed. Up to 1000 characters.
    note: Option<String>,
}

/// Stores the login of a server's remote console. The customer sees it in the dashboard.
#[utoipa::path(
    put,
    path = "/{id}/remote-access",
    tag = "Admin Services",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = NewRemoteAccess,
    responses(
        (status = 200, description = "Saved", body = OkResponse),
        (status = 400, description = "Not an address", body = ErrorResponse),
        (status = 403, description = "Insufficient permissions", body = ErrorResponse),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub(crate) async fn set_remote_access(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<NewRemoteAccess>,
) -> Result<Json<OkResponse>, ApiError> {
    crate::require_permission!(auth, state, "services.manage");
    let service = service(&state, id).await?;
    let address = payload.address.trim();
    let is_web = reqwest::Url::parse(address).is_ok_and(|u| matches!(u.scheme(), "https" | "http") && u.host_str().is_some());
    if !is_web || address.len() > 300 {
        return Err(ApiError::BadRequest("Enter the address of the console, beginning with https://.".into()));
    }
    let username = payload.username.trim();
    let note = payload.note.as_deref().map(str::trim).filter(|n| !n.is_empty());
    if username.len() > 200 || note.is_some_and(|n| n.chars().count() > 1000) {
        return Err(ApiError::BadRequest("The user name or note is too long.".into()));
    }
    let password = payload.password.as_deref().filter(|p| !p.is_empty());
    let sealed = password
        .map(|p| vaultscope_common::crypto::encrypt_secret_string(&state.config.encryption_key_bytes(), p))
        .transpose()
        .map_err(|e| ApiError::Internal(format!("the remote access password can't be sealed: {e}")))?;
    sqlx::query(
        "INSERT INTO service_remote_access (service_id, address, username, encrypted_password, note, updated_by)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (service_id) DO UPDATE SET
             address = EXCLUDED.address, username = EXCLUDED.username, note = EXCLUDED.note,
             encrypted_password = COALESCE(EXCLUDED.encrypted_password, service_remote_access.encrypted_password),
             updated_by = EXCLUDED.updated_by, updated_at = now()",
    )
    .bind(id)
    .bind(address)
    .bind(username)
    .bind(sealed)
    .bind(note)
    .bind(auth.0.sub)
    .execute(&state.db)
    .await?;
    log(&state, &auth, &service, "remote_access_set", format!("Remote access of \"{}\": {address}", service.name));
    Ok(Json(OkResponse { ok: true }))
}

/// Forgets the login of a server's remote console.
#[utoipa::path(
    delete,
    path = "/{id}/remote-access",
    tag = "Admin Services",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses(
        (status = 200, description = "Forgotten", body = OkResponse),
        (status = 403, description = "Insufficient permissions", body = ErrorResponse),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub(crate) async fn delete_remote_access(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<OkResponse>, ApiError> {
    crate::require_permission!(auth, state, "services.manage");
    let service = service(&state, id).await?;
    sqlx::query("DELETE FROM service_remote_access WHERE service_id = $1").bind(id).execute(&state.db).await?;
    log(&state, &auth, &service, "remote_access_removed", format!("Removed the remote access of \"{}\"", service.name));
    Ok(Json(OkResponse { ok: true }))
}
