pub mod admin;
pub mod analytics;
pub mod passkeys;
pub mod auth;
pub mod health;
pub mod oauth;
pub mod ocd_sso;
pub mod password_reset;
pub mod storefront;
pub mod webhooks;

use axum::{
    body::Body,
    extract::{Path, State},
    http::{
        header::{CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS},
        HeaderMap, HeaderValue, StatusCode,
    },
    response::Response,
    Json, Router,
};
use axum_csrf::CsrfToken;
use serde_json::{json, Value};
use utoipa::OpenApi;
use utoipa_axum::{router::OpenApiRouter, routes};
use utoipa_scalar::{Scalar, Servable};

use crate::auth::{authenticate_any_bearer, Audience, AuthAdmin};
use crate::error::ApiError;
use crate::middleware::csrf::csrf_middleware;
use crate::middleware::rate_limit::{rate_limit_middleware, RateLimiter};
use crate::openapi::CsrfTokenResponse;
use crate::state::AppState;

#[utoipa::path(
    get,
    path = "/api/csrf",
    tag = "Auth",
    responses(
        (status = 200, description = "CSRF authenticity token and cookie", body = CsrfTokenResponse)
    )
)]
pub(crate) async fn csrf_token(token: CsrfToken) -> (CsrfToken, Json<Value>) {
    (
        token.clone(),
        Json(json!({ "token": token.authenticity_token().unwrap_or_default() })),
    )
}

fn is_safe_ticket_filename(filename: &str) -> bool {
    !filename.is_empty()
        && filename.len() <= 128
        && !filename.starts_with('.')
        && !filename.contains("..")
        && filename
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

fn attachment_content_type(filename: &str) -> &'static str {
    let lower = filename.to_ascii_lowercase();
    if lower.ends_with(".webp") {
        "image/webp"
    } else if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".txt") {
        "text/plain; charset=utf-8"
    } else if lower.ends_with(".zip") {
        "application/zip"
    } else {
        "application/octet-stream"
    }
}

/// Ticket attachments live outside `/api/storefront`, so the key middleware does not
/// run here. Apply the same checks: the key needs `tickets:read` and a matching channel.
async fn require_key_may_read_tickets(headers: &HeaderMap, state: &AppState) -> Result<(), ApiError> {
    use crate::auth::permissions;
    let token = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .ok_or(ApiError::Unauthorized)?;
    let key = crate::auth::verify_customer_api_key_db(&state.db, token).await?;
    let via_mcp = permissions::is_mcp_gateway_request(
        headers.get(permissions::MCP_GATEWAY_HEADER).and_then(|h| h.to_str().ok()),
    );
    if !permissions::channel_allowed(&key.channels, via_mcp) {
        return Err(ApiError::ForbiddenMsg(
            "This API key is not enabled for this channel.".into(),
        ));
    }
    if !permissions::expand_grants(&key.scopes).contains("tickets:read") {
        return Err(ApiError::ForbiddenMsg(
            "This API key does not have the permission required for this request.".into(),
        ));
    }
    Ok(())
}

pub(crate) async fn download_ticket_attachment(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(filename): Path<String>,
) -> Result<Response, ApiError> {
    if !is_safe_ticket_filename(&filename) {
        return Err(ApiError::BadRequest("Invalid attachment filename".into()));
    }

    let claims = authenticate_any_bearer(&headers, &state).await?;
    match claims.audience {
        Audience::Admin => {
            let admin = AuthAdmin(claims);
            crate::middleware::rbac::check_permission(&admin, &state, "tickets.view").await?;
        }
        Audience::Storefront => {
            if crate::auth::is_api_key_session(&claims) {
                require_key_may_read_tickets(&headers, &state).await?;
            }
            let owns_attachment: bool = sqlx::query_scalar(
                r#"SELECT EXISTS (
                       SELECT 1
                       FROM ticket_attachments ta
                       JOIN tickets t ON t.id = ta.ticket_id
                       WHERE ta.filename = $1
                         AND t.customer_id = $2
                         AND ta.is_internal = false
                   )"#,
            )
            .bind(&filename)
            .bind(claims.sub)
            .fetch_one(&state.db)
            .await?;

            if !owns_attachment {
                return Err(ApiError::Forbidden);
            }
        }
    }

    let file_path = crate::media::get_uploads_root()
        .join("tickets")
        .join(&filename);
    let bytes = match tokio::fs::read(&file_path).await {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(ApiError::NotFound("Attachment not found".into()));
        }
        Err(e) => {
            return Err(ApiError::Internal(format!(
                "Failed to read ticket attachment: {}",
                e
            )));
        }
    };

    let content_type = attachment_content_type(&filename);
    let disposition = format!("attachment; filename=\"{}\"", filename);

    let mut response = Response::new(Body::from(bytes));
    *response.status_mut() = StatusCode::OK;
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    if let Ok(disp_val) = HeaderValue::from_str(&disposition) {
        headers.insert(CONTENT_DISPOSITION, disp_val);
    }
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));

    Ok(response)
}

pub fn build_router(state: AppState) -> Router {
    let admin_rate_limiter = RateLimiter::new(2400, 60); // 2400 requests per 60 seconds
    let storefront_rate_limiter = RateLimiter::new(120, 60); // 120 requests per 60 seconds
    let ingress_rate_limiter = RateLimiter::new(2400, 60); // Internal Wings Caddy sync / TLS ask
    let ticket_download_limiter = RateLimiter::new(120, 60);
    let auth_rate_limiter = RateLimiter::new(120, 60); // 120 requests per 60 seconds (strict auth routes apply 20/min)

    let csrf_secret = crate::middleware::csrf::CsrfJwtSecret(state.config.jwt_secret.clone());
    let csrf_db = crate::middleware::csrf::CsrfDbPool(state.db.clone());

    let admin_router = admin::routes()
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            csrf_middleware,
        ))
        .layer(axum::extract::Extension(csrf_secret.clone()))
        .layer(axum::extract::Extension(csrf_db.clone()))
        .layer(axum::middleware::from_fn(rate_limit_middleware))
        .layer(axum::extract::Extension(admin_rate_limiter));

    let storefront_router = storefront::routes(&state)
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            csrf_middleware,
        ))
        .layer(axum::extract::Extension(csrf_secret))
        .layer(axum::extract::Extension(csrf_db))
        .layer(axum::middleware::from_fn(rate_limit_middleware))
        .layer(axum::extract::Extension(storefront_rate_limiter));

    let ocd_ingress_router = storefront::ocd::ingress_routes()
        .layer(axum::middleware::from_fn(rate_limit_middleware))
        .layer(axum::extract::Extension(ingress_rate_limiter));

    let (router, api) = OpenApiRouter::with_openapi(crate::openapi::ApiDoc::openapi())
        .routes(routes!(csrf_token))
        .nest("/api/health", health::routes())
        .nest(
            "/api/auth",
            auth::routes(&state)
                .layer(axum::middleware::from_fn(rate_limit_middleware))
                .layer(axum::extract::Extension(auth_rate_limiter)),
        )
        .nest("/api/webhooks", webhooks::routes())
        .nest(
            "/api/oauth/ocd",
            ocd_sso::oauth_routes()
                .layer(axum::middleware::from_fn(rate_limit_middleware))
                .layer(axum::extract::Extension(RateLimiter::new(120, 60))),
        )
        .nest(
            "/api/analytics",
            analytics::routes()
                .layer(axum::middleware::from_fn(rate_limit_middleware))
                .layer(axum::extract::Extension(RateLimiter::new(30, 60))),
        )
        .nest("/api/admin", admin_router)
        .nest("/api/storefront/ocd", ocd_ingress_router)
        .nest("/api/storefront", storefront_router)
        .split_for_parts();

    // The customer API spec is public in every environment; the full spec (admin included)
    // stays dev-only below.
    let public_spec = serde_json::to_value(&api)
        .map(|full| crate::openapi::public_storefront_spec(&full))
        .and_then(|spec| serde_json::to_vec(&spec))
        .unwrap_or_else(|e| {
            tracing::error!("Failed to build the public OpenAPI spec: {e}");
            b"{}".to_vec()
        });
    let public_spec = axum::body::Bytes::from(public_spec);
    let mut router = router.route(
        crate::openapi::PUBLIC_SPEC_PATH,
        axum::routing::get(move || {
            let body = public_spec.clone();
            async move {
                (
                    [
                        (CONTENT_TYPE, HeaderValue::from_static("application/json")),
                        (CACHE_CONTROL, HeaderValue::from_static("public, max-age=300")),
                    ],
                    body,
                )
            }
        }),
    );
    if state.config.dev_mode {
        let spec = api.clone();
        router = router
            .route(
                "/api/openapi.json",
                axum::routing::get(move || {
                    let spec = spec.clone();
                    async move { Json(spec) }
                }),
            )
            .merge(Scalar::with_url("/api/docs", api));
    }

    let uploads_path = crate::media::get_uploads_root();
    let ticket_download_router = Router::new()
        .route(
            "/api/uploads/tickets/{filename}",
            axum::routing::get(download_ticket_attachment),
        )
        .layer(axum::middleware::from_fn(rate_limit_middleware))
        .layer(axum::extract::Extension(ticket_download_limiter));
    // A player asks for a video in many small parts.
    let shared_files = storefront::storage_shares::public_routes()
        .layer(axum::middleware::from_fn(rate_limit_middleware))
        .layer(axum::extract::Extension(RateLimiter::new(1200, 60)));
    let server_backups = storefront::server_backups::public_routes()
        .layer(axum::middleware::from_fn(rate_limit_middleware))
        .layer(axum::extract::Extension(RateLimiter::new(60, 60)));
    let moves = storefront::ocd_moves::public_routes()
        .layer(axum::middleware::from_fn(rate_limit_middleware))
        .layer(axum::extract::Extension(RateLimiter::new(120, 60)));
    let mut app = router.merge(ticket_download_router).nest("/api/m", moves).nest("/api/b", server_backups).nest("/api/s", shared_files).nest("/api/oauth", oauth::routes()).merge(oauth::metadata_routes());

    for public_dir in ["blog", "media", "avatars", "products"] {
        let dir_path = uploads_path.join(public_dir);
        app = app
            .nest_service(
                &format!("/uploads/{}", public_dir),
                tower_http::services::ServeDir::new(&dir_path),
            )
            .nest_service(
                &format!("/api/uploads/{}", public_dir),
                tower_http::services::ServeDir::new(&dir_path),
            );
    }

    app.with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[tokio::test]
    async fn test_build_router_registers_all_routes_without_panic() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://postgres:postgres@127.0.0.1:5432/vaultscope_test")
            .expect("lazy pool");
        let cfg = crate::config::Config {
            database_url: "postgres://postgres:postgres@127.0.0.1:5432/vaultscope_test".to_string(),
            db_max_connections: 1,
            host: "127.0.0.1".to_string(),
            port: 3000,
            jwt_secret: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
            encryption_key: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
            authentik_enabled: false,
            authentik_issuer: String::new(),
            authentik_client_id_admin: String::new(),
            authentik_client_id_storefront: String::new(),
            authentik_client_secret_admin: String::new(),
            authentik_client_secret_storefront: String::new(),
            authentik_api_token: None,
            stripe_secret_key: None,
            cors_origins: vec!["https://vaultscope.de".to_string()],
            job_poll_interval_secs: 5,
            redis_url: "redis://127.0.0.1:6379".to_string(),
            hetzner_api_token: None,
            reliablesite_api_key: None,
            reliablesite_api_url: None,
            reliablesite_order_api_url: None,
            reliablesite_inventory_url: None,
            reliablesite_payment_method: None,
            reliablesite_live_fx_enabled: false,
            reliablesite_usd_to_eur_rate: rust_decimal::Decimal::new(91, 2),
            reliablesite_markup_percent: rust_decimal::Decimal::new(15, 0),
            default_tax_rate_percent: rust_decimal::Decimal::ZERO,
            sftpgo_url: None,
            sftpgo_user: None,
            sftpgo_pass: None,
            pelican_url: "https://panel.vaultscope.de".to_string(),
            pelican_app_api_key: None,
            pelican_client_api_key: None,
            pelican_default_egg_id: 1,
            pelican_default_node_id: None,
            stripe_webhook_secret: None,
            smtp_host: None,
            smtp_username: None,
            smtp_password: None,
            smtp_from: None,
            dev_mode: false,
            storefront_url: "https://vaultscope.de".to_string(),
            ocd_sso: None,
        };
        let (ticket_bus, _) = tokio::sync::broadcast::channel(16);
        let state = AppState {
            db: pool,
            config: Arc::new(cfg),
            csrf_config: axum_csrf::CsrfConfig::default(),
            redis: None,
            ticket_bus,
            sse_tickets: crate::state::new_sse_tickets(),
            impersonation_codes: crate::state::new_impersonation_codes(),
        };
        let _router = build_router(state);
    }
}
