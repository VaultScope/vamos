//! A customer's SFTP storage: how full it is, its password, and the SSH keys that open it.

use axum::extract::{Path, State};
use axum::http::header;
use axum::response::IntoResponse;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;
use vaultscope_connectors::sftpgo::{SftpGo, StorageUse};
use vaultscope_connectors::ConnectorError;
use vaultscope_db::models::{Service, ServiceStatus};

use super::services::get_service_provider;
use super::ssh_keys;
use crate::activity::by_customer;
use crate::auth::AuthCustomer;
use crate::error::ApiError;
use crate::openapi::ErrorResponse;
use crate::servers;
use crate::state::AppState;

pub(super) const PORT: u16 = 2022;
pub(super) const MOST_KEYS: usize = 10;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(get_storage))
        .routes(routes!(new_storage_password))
        .routes(routes!(set_storage_keys))
}

#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub(crate) struct StorageKey {
    /// The key as it goes into a file, in one line.
    key: String,
    /// `ssh-ed25519`, `ssh-rsa`, ...
    kind: String,
    /// What stands behind the key, usually whose it is.
    comment: Option<String>,
    /// As `ssh-keygen -lf` prints it: `SHA256:...`
    fingerprint: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct StorageView {
    host: String,
    port: u16,
    username: String,
    used_bytes: Option<i64>,
    /// `null` = no limit, or not known.
    quota_bytes: Option<i64>,
    files: Option<i64>,
    /// Exact to ten minutes.
    last_login_at: Option<DateTime<Utc>>,
    keys: Vec<StorageKey>,
    /// Why there are no figures: `not_connected` or `unreachable` (try again).
    unavailable: Option<&'static str>,
}

fn read_key(line: &str) -> Option<StorageKey> {
    ssh_keys::read_key(line).map(shown)
}

fn shown(key: ssh_keys::PublicKey) -> StorageKey {
    StorageKey { key: key.line, kind: key.kind, comment: key.comment, fingerprint: key.fingerprint }
}

/// Where every storage is reached.
pub(super) fn host() -> String {
    std::env::var("SFTP_DOMAIN").ok().filter(|h| !h.trim().is_empty()).unwrap_or_else(|| "sftp.vaultscope.de".into())
}

fn view(service: &Service, usage: Result<StorageUse, &'static str>) -> StorageView {
    let plan = service.quota_gb.map(|gb| i64::from(gb) * 1024 * 1024 * 1024);
    let empty = StorageView {
        host: host(),
        port: PORT,
        username: service.provider_resource_id.clone(),
        used_bytes: None,
        quota_bytes: plan,
        files: None,
        last_login_at: None,
        keys: Vec::new(),
        unavailable: None,
    };
    match usage {
        Ok(u) => StorageView {
            used_bytes: Some(u.used_bytes),
            quota_bytes: Some(u.quota_bytes).filter(|q| *q > 0),
            files: Some(u.files),
            last_login_at: u.last_login,
            keys: u.keys.iter().filter_map(|k| read_key(k)).collect(),
            ..empty
        },
        Err(why) => StorageView { unavailable: Some(why), ..empty },
    }
}

/// The customer's own storage, and the file server it is on.
pub(super) async fn own_storage(state: &AppState, customer: Uuid, id: Uuid) -> Result<(Service, Option<SftpGo>), ApiError> {
    let service: Service = sqlx::query_as("SELECT * FROM services WHERE id = $1 AND customer_id = $2")
        .bind(id)
        .bind(customer)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("service not found".into()))?;
    if get_service_provider(&state.db, &service).await != "sftpgo" {
        return Err(ApiError::BadRequest("This only works for SFTP storage.".into()));
    }
    let ready = service.status == ServiceStatus::Running && !service.provider_resource_id.trim().is_empty();
    let server = if ready { servers::sftpgo(&state.config) } else { None };
    Ok((service, server))
}

/// The storage is named in the body, where the check of the address doesn't see it.
pub(super) fn within_reach(key: &Option<axum::Extension<crate::auth::AuthenticatedApiKey>>, storage: Uuid) -> Result<(), ApiError> {
    match key {
        Some(key) if !key.sees(storage) => Err(ApiError::ForbiddenMsg("This API key doesn't cover this storage.".into())),
        _ => Ok(()),
    }
}

pub(super) fn not_now() -> ApiError {
    ApiError::BadRequest("The storage isn't active right now.".into())
}

pub(super) fn explain(e: ConnectorError) -> ApiError {
    tracing::warn!("the file server refused: {e}");
    ApiError::Connector(e)
}

/// How full a storage is, how to reach it, and the SSH keys that open it.
#[utoipa::path(
    get,
    path = "/{id}/storage",
    tag = "Storefront Storage",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses(
        (status = 200, description = "The storage", body = StorageView),
        (status = 400, description = "Not a storage", body = ErrorResponse),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub(crate) async fn get_storage(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<StorageView>, ApiError> {
    let (service, server) = own_storage(&state, auth.0.sub, id).await?;
    let usage = match server {
        None => Err("not_connected"),
        Some(api) => api.storage(service.provider_resource_id.trim()).await.map_err(|e| {
            tracing::warn!("storage of service {id} can't be read: {e}");
            if matches!(e, ConnectorError::NotFound(_)) { "not_connected" } else { "unreachable" }
        }),
    };
    Ok(Json(view(&service, usage)))
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct StorageLogin {
    username: String,
    password: String,
}

/// Gives a storage a new password. Whoever is connected with the old one is disconnected.
#[utoipa::path(
    post,
    path = "/{id}/storage/password",
    tag = "Storefront Storage",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses(
        (status = 200, description = "The new login", body = StorageLogin),
        (status = 400, description = "Not active", body = ErrorResponse),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub(crate) async fn new_storage_password(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    let (service, server) = own_storage(&state, auth.0.sub, id).await?;
    let api = server.ok_or_else(not_now)?;
    let username = service.provider_resource_id.trim().to_string();
    let password = vaultscope_common::crypto::generate_random_secret(24);
    api.set_password(&username, &password).await.map_err(explain)?;
    servers::store_password(&state, id, &password).await?;
    by_customer(&state, &auth.0, "services", "storage_password_changed", id, format!("Made a new password for \"{}\"", service.name));
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(StorageLogin { username, password })))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct StorageKeys {
    /// Every key that should open the storage from now on, one per entry.
    keys: Vec<String>,
}

/// Sets the SSH keys that open a storage. The password goes on working.
#[utoipa::path(
    put,
    path = "/{id}/storage/keys",
    tag = "Storefront Storage",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = StorageKeys,
    responses(
        (status = 200, description = "The storage with its keys", body = StorageView),
        (status = 400, description = "Not a public key, or too many", body = ErrorResponse),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub(crate) async fn set_storage_keys(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<StorageKeys>,
) -> Result<Json<StorageView>, ApiError> {
    let mut keys: Vec<StorageKey> = Vec::new();
    for line in &payload.keys {
        let key = shown(ssh_keys::pasted_key(line)?);
        if keys.iter().any(|k| k.fingerprint == key.fingerprint) {
            continue;
        }
        keys.push(key);
    }
    if keys.len() > MOST_KEYS {
        return Err(ApiError::BadRequest("A storage can have 10 keys at most.".into()));
    }
    let (service, server) = own_storage(&state, auth.0.sub, id).await?;
    let api = server.ok_or_else(not_now)?;
    let lines: Vec<String> = keys.into_iter().map(|k| k.key).collect();
    let usage = api.set_keys(service.provider_resource_id.trim(), &lines).await.map_err(explain)?;
    by_customer(&state, &auth.0, "services", "storage_keys_changed", id, format!("\"{}\" opens with {} SSH keys", service.name, lines.len()));
    Ok(Json(view(&service, Ok(usage))))
}

#[cfg(test)]
mod tests {
    use super::*;

    // The public host key of github.com, because GitHub publishes the fingerprint too.
    const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

    #[test]
    fn public_keys_are_read_with_their_fingerprint() {
        let key = read_key(&format!("  {KEY}   robin@laptop\n")).unwrap();
        assert_eq!((key.kind.as_str(), key.comment.as_deref()), ("ssh-ed25519", Some("robin@laptop")));
        assert_eq!(key.key, format!("{KEY} robin@laptop"));
        assert_eq!(key.fingerprint, "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU");
        assert_eq!(read_key(KEY).unwrap().key, KEY);
    }

    #[test]
    fn what_is_no_public_key_is_refused() {
        let body = KEY.split(' ').nth(1).unwrap();
        for wrong in [
            "",
            "ssh-ed25519",
            "ssh-ed25519 hello",
            // Says it is another kind than it is.
            &format!("ssh-rsa {body}"),
            // Options in front could run a program.
            &format!("command=\"sh\" {KEY}"),
            &format!("ssh-ed25519 {}", &body[..24]),
        ] {
            assert_eq!(read_key(wrong), None, "{wrong}");
        }
    }
}
