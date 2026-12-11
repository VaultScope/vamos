use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;
use vaultscope_db::models::{ActorType, CustomerApiKey};

use crate::activity;
use crate::auth::permissions::{expand_grants, normalize_channels};
use crate::auth::{
    hash_api_key, is_api_key_session, normalize_api_key_scopes, AuthCustomer,
    AuthenticatedApiKey, CUSTOMER_API_KEY_PREFIX,
};
use crate::error::ApiError;
use crate::openapi::{DeletedResponse, ErrorResponse};
use crate::state::AppState;

const MAX_ACTIVE_API_KEYS: i64 = 25;
const MAX_EXPIRY_DAYS: i64 = 3650;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_api_keys, create_api_key))
        .routes(routes!(current_api_key))
        .routes(routes!(revoke_api_key))
}

#[derive(Serialize, ToSchema)]
pub(crate) struct ApiKeySummary {
    id: Uuid,
    name: String,
    key_prefix: String,
    scopes: Vec<String>,
    channels: Vec<String>,
    last_used_at: Option<DateTime<Utc>>,
    expires_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

impl From<CustomerApiKey> for ApiKeySummary {
    fn from(k: CustomerApiKey) -> Self {
        Self {
            id: k.id,
            name: k.name,
            key_prefix: k.key_prefix,
            scopes: k.scopes,
            channels: k.channels,
            last_used_at: k.last_used_at,
            expires_at: k.expires_at,
            created_at: k.created_at,
        }
    }
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct CreateApiKeyPayload {
    name: String,
    #[serde(default)]
    expires_in_days: Option<i64>,
    /// Granular permissions (e.g. `orders:ocd`, `services:power`) or legacy bundles
    /// (`read`, `services`, `support`, `full`). Omitted = `full`.
    #[serde(default)]
    scopes: Option<Vec<String>>,
    /// Where the key may be used: `api` (direct REST calls) and/or `mcp`
    /// (through the hosted VaultScope MCP server). Omitted = both.
    #[serde(default)]
    channels: Option<Vec<String>>,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct CreateApiKeyResponse {
    id: Uuid,
    name: String,
    key_prefix: String,
    token: String,
    scopes: Vec<String>,
    channels: Vec<String>,
    expires_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

#[utoipa::path(
    get,
    path = "/",
    tag = "Storefront API Keys",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Active customer API keys", body = Vec<ApiKeySummary>),
        (status = 401, description = "Unauthorized", body = ErrorResponse)
    )
 )]
pub(crate) async fn list_api_keys(
    auth: AuthCustomer,
    State(state): State<AppState>,
) -> Result<Json<Vec<ApiKeySummary>>, ApiError> {
    let keys = sqlx::query_as::<_, CustomerApiKey>(
        r#"SELECT id, customer_id, name, key_prefix, key_hash, scopes, channels, last_used_at, expires_at, revoked_at, created_at
           FROM customer_api_keys
           WHERE customer_id = $1 AND revoked_at IS NULL
           ORDER BY created_at DESC"#,
    )
    .bind(auth.0.sub)
    .fetch_all(&state.db)
    .await?;

    Ok(Json(keys.into_iter().map(ApiKeySummary::from).collect()))
}

#[utoipa::path(
    post,
    path = "/",
    tag = "Storefront API Keys",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    request_body = CreateApiKeyPayload,
    responses(
        (status = 201, description = "API key created (plaintext token returned once)", body = CreateApiKeyResponse),
        (status = 400, description = "Validation error", body = ErrorResponse),
        (status = 403, description = "API keys cannot mint new API keys", body = ErrorResponse)
    )
 )]
pub(crate) async fn create_api_key(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Json(payload): Json<CreateApiKeyPayload>,
) -> Result<(StatusCode, Json<CreateApiKeyResponse>), ApiError> {
    if is_api_key_session(&auth.0) {
        return Err(ApiError::Forbidden);
    }

    let trimmed_name = payload.name.trim();
    if trimmed_name.is_empty() || trimmed_name.chars().count() > 80 {
        return Err(ApiError::BadRequest(
            "API key name must be between 1 and 80 characters".into(),
        ));
    }

    let expires_at = match payload.expires_in_days {
        Some(days) => {
            if !(1..=MAX_EXPIRY_DAYS).contains(&days) {
                return Err(ApiError::BadRequest(format!(
                    "expires_in_days must be between 1 and {}",
                    MAX_EXPIRY_DAYS
                )));
            }
            Some(Utc::now() + Duration::days(days))
        }
        None => None,
    };

    let scopes = normalize_api_key_scopes(payload.scopes.as_deref())?;
    let channels = normalize_channels(payload.channels.as_deref())?;

    let active_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM customer_api_keys WHERE customer_id = $1 AND revoked_at IS NULL",
    )
    .bind(auth.0.sub)
    .fetch_one(&state.db)
    .await?;

    if active_count >= MAX_ACTIVE_API_KEYS {
        return Err(ApiError::BadRequest(format!(
            "Maximum of {} active API keys reached; revoke an unused key first",
            MAX_ACTIVE_API_KEYS
        )));
    }

    let mut random_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut random_bytes);
    let random_hex = hex::encode(random_bytes);
    let plaintext_token = format!("{}{}", CUSTOMER_API_KEY_PREFIX, random_hex);
    let key_prefix = format!("{}{}", CUSTOMER_API_KEY_PREFIX, &random_hex[..8]);
    let key_hash = hash_api_key(&plaintext_token);

    let key = sqlx::query_as::<_, CustomerApiKey>(
        r#"INSERT INTO customer_api_keys (id, customer_id, name, key_prefix, key_hash, scopes, channels, expires_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
           RETURNING id, customer_id, name, key_prefix, key_hash, scopes, channels, last_used_at, expires_at, revoked_at, created_at"#,
    )
    .bind(Uuid::now_v7())
    .bind(auth.0.sub)
    .bind(trimmed_name)
    .bind(&key_prefix)
    .bind(&key_hash)
    .bind(&scopes)
    .bind(&channels)
    .bind(expires_at)
    .fetch_one(&state.db)
    .await?;

    activity::spawn_record(
        state.db.clone(),
        Some(auth.0.sub),
        ActorType::Customer,
        auth.0.email.clone(),
        "security".into(),
        "api_key_created".into(),
        key_prefix.clone(),
        format!(
            "Created API key '{}' (permissions: {}; channels: {})",
            trimmed_name,
            key.scopes.join(", "),
            key.channels.join(", ")
        ),
    );

    Ok((
        StatusCode::CREATED,
        Json(CreateApiKeyResponse {
            id: key.id,
            name: key.name,
            key_prefix: key.key_prefix,
            token: plaintext_token,
            scopes: key.scopes,
            channels: key.channels,
            expires_at: key.expires_at,
            created_at: key.created_at,
        }),
    ))
}

#[utoipa::path(
    delete,
    path = "/{id}",
    tag = "Storefront API Keys",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(
        ("id" = Uuid, Path, description = "API Key ID")
    ),
    responses(
        (status = 200, description = "API key revoked", body = DeletedResponse),
        (status = 403, description = "API keys cannot revoke other API keys", body = ErrorResponse),
        (status = 404, description = "API key not found", body = ErrorResponse)
    )
 )]
pub(crate) async fn revoke_api_key(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<DeletedResponse>, ApiError> {
    if is_api_key_session(&auth.0) {
        return Err(ApiError::Forbidden);
    }

    let revoked_prefix: Option<String> = sqlx::query_scalar(
        r#"UPDATE customer_api_keys
           SET revoked_at = NOW()
           WHERE id = $1 AND customer_id = $2 AND revoked_at IS NULL
           RETURNING key_prefix"#,
    )
    .bind(id)
    .bind(auth.0.sub)
    .fetch_optional(&state.db)
    .await?;

    let Some(key_prefix) = revoked_prefix else {
        return Err(ApiError::NotFound("API key not found".into()));
    };

    activity::spawn_record(
        state.db.clone(),
        Some(auth.0.sub),
        ActorType::Customer,
        auth.0.email.clone(),
        "security".into(),
        "api_key_revoked".into(),
        key_prefix.clone(),
        format!("Revoked API key {}", key_prefix),
    );

    Ok(Json(DeletedResponse { deleted: true }))
}

#[derive(Serialize, ToSchema)]
pub(crate) struct CurrentApiKeyResponse {
    /// `api_key` when called with an API key, `session` for a dashboard login.
    auth_type: String,
    id: Option<Uuid>,
    name: Option<String>,
    /// Permissions as stored on the key (granular or legacy bundles).
    scopes: Vec<String>,
    /// Effective granular permissions after expanding bundles.
    permissions: Vec<String>,
    channels: Vec<String>,
    /// Where this key may be used: `api` (REST API directly), `mcp` (VaultScope MCP server), or both.
    /// Same values as `channels`.
    types: Vec<String>,
    /// How this request arrived: `api`, `mcp`, or `dashboard` for a browser sign-in.
    via: String,
    expires_at: Option<DateTime<Utc>>,
}

#[utoipa::path(
    get,
    path = "/self",
    tag = "Storefront API Keys",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Permissions and channels of the calling credential", body = CurrentApiKeyResponse),
        (status = 401, description = "Unauthorized", body = ErrorResponse)
    )
 )]
pub(crate) async fn current_api_key(
    _auth: AuthCustomer,
    headers: axum::http::HeaderMap,
    key: Option<axum::Extension<AuthenticatedApiKey>>,
) -> Result<Json<CurrentApiKeyResponse>, ApiError> {
    use crate::auth::permissions::{is_mcp_gateway_request, MCP_GATEWAY_HEADER};
    let Some(axum::Extension(k)) = key else {
        let all: Vec<String> = expand_grants(&["full".to_string()])
            .into_iter()
            .map(str::to_string)
            .collect();
        return Ok(Json(CurrentApiKeyResponse {
            auth_type: "session".into(),
            id: None,
            name: None,
            scopes: vec!["full".into()],
            permissions: all,
            channels: vec!["api".into()],
            types: vec!["api".into()],
            via: "dashboard".into(),
            expires_at: None,
        }));
    };
    Ok(Json(CurrentApiKeyResponse {
        auth_type: "api_key".into(),
        id: Some(k.key_id),
        name: Some(k.name.clone()),
        permissions: expand_grants(&k.scopes).into_iter().map(str::to_string).collect(),
        scopes: k.scopes,
        types: k.channels.clone(),
        channels: k.channels,
        via: if is_mcp_gateway_request(headers.get(MCP_GATEWAY_HEADER).and_then(|h| h.to_str().ok())) {
            "mcp".into()
        } else {
            "api".into()
        },
        expires_at: k.expires_at,
    }))
}
