//! What apps call to get into an account (see `crate::apps`). The customer's side, where the yes is
//! given, is `/api/storefront/api-keys/request`.
//!
//! * `GET  /.well-known/oauth-authorization-server` tells MCP clients the addresses below (RFC 8414).
//!   Clients look for it on the site itself, whose web server passes it on to here.
//! * `POST /api/oauth/register` lets an MCP client introduce itself (RFC 7591).
//! * `POST /api/oauth/device` starts a connection for Vi, which has no browser (RFC 8628).
//! * `POST /api/oauth/token` hands out keys and tokens after the customer's yes.
//! * `POST /api/oauth/revoke` takes them back (RFC 7009).

use axum::extract::rejection::{FormRejection, JsonRejection};
use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Form, Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::apps::{self, No};
use crate::auth::permissions::{self, GRANULAR_PERMISSIONS};
use crate::middleware::rate_limit::{rate_limit_middleware, RateLimiter};
use crate::state::AppState;

pub fn routes() -> Router<AppState> {
    let limited = |routes: Router<AppState>, per_minute| {
        routes.layer(axum::middleware::from_fn(rate_limit_middleware)).layer(Extension(RateLimiter::new(per_minute, 60)))
    };
    Router::new()
        .merge(limited(Router::new().route("/register", axum::routing::post(register)), 20))
        // Vi asks for every member from one address, every five seconds while a link is open.
        .merge(limited(
            Router::new().route("/device", axum::routing::post(device)).route("/token", axum::routing::post(token)).route("/revoke", axum::routing::post(revoke)),
            600,
        ))
}

pub fn metadata_routes() -> Router<AppState> {
    Router::new().route("/.well-known/oauth-authorization-server", axum::routing::get(metadata))
}

fn answer(status: StatusCode, body: Value) -> Response {
    (status, [(header::CACHE_CONTROL, "no-store"), (header::PRAGMA, "no-cache")], Json(body)).into_response()
}

fn no(because: &str) -> Response {
    let status = match because {
        "invalid_client" => StatusCode::UNAUTHORIZED,
        "server_error" => StatusCode::INTERNAL_SERVER_ERROR,
        "temporarily_unavailable" => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::BAD_REQUEST,
    };
    match why(because) {
        Some(text) => answer(status, json!({ "error": because, "error_description": text })),
        None => answer(status, json!({ "error": because })),
    }
}

/// For whoever reads the client's log. Clients themselves go by the code.
fn why(because: &str) -> Option<&'static str> {
    Some(match because {
        "invalid_grant" => "This sign-in has ended, was used already or was removed. Sign in again.",
        "invalid_client" => "This client is not known here. Register it again.",
        "invalid_target" => "The resource must be the address of the VaultScope MCP server.",
        "invalid_redirect_uri" => "Redirect addresses need https, or http on this computer.",
        "invalid_client_metadata" => "The registration must be JSON with at least one redirect address.",
        "temporarily_unavailable" => "Signing in with apps is not set up here. Use an API key.",
        _ => return None,
    })
}

async fn metadata(State(state): State<AppState>) -> Response {
    if !permissions::mcp_gateway_ready() {
        return answer(StatusCode::NOT_FOUND, json!({ "error": "MCP clients can't sign in here" }));
    }
    let site = apps::issuer(&state);
    let body = json!({
        "issuer": site,
        "authorization_endpoint": format!("{site}/dashboard/api"),
        "token_endpoint": format!("{site}/api/oauth/token"),
        "registration_endpoint": format!("{site}/api/oauth/register"),
        "revocation_endpoint": format!("{site}/api/oauth/revoke"),
        "scopes_supported": GRANULAR_PERMISSIONS,
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "revocation_endpoint_auth_methods_supported": ["none"],
        "authorization_response_iss_parameter_supported": true,
        "client_id_metadata_document_supported": true,
        "service_documentation": "https://docs.vaultscope.de/mcp/setup",
    });
    ([(header::CACHE_CONTROL, "public, max-age=300")], Json(body)).into_response()
}

#[derive(Deserialize)]
struct Registration {
    client_name: Option<String>,
    #[serde(default)]
    redirect_uris: Vec<String>,
}

async fn register(State(state): State<AppState>, body: Result<Json<Registration>, JsonRejection>) -> Response {
    if !permissions::mcp_gateway_ready() {
        return no("temporarily_unavailable");
    }
    let Ok(Json(asked)) = body else { return no("invalid_client_metadata") };
    match apps::register(&state, asked.client_name.as_deref(), asked.redirect_uris).await {
        Ok(client) => answer(
            StatusCode::CREATED,
            json!({
                "client_id": client.id,
                "client_id_issued_at": chrono::Utc::now().timestamp(),
                "client_name": client.name,
                "redirect_uris": client.redirect_uris,
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
            }),
        ),
        Err(because) => no(because),
    }
}

#[derive(Deserialize)]
struct DeviceForm {
    client_id: Option<String>,
    client_secret: Option<String>,
    scope: Option<String>,
    /// Whom Vi asks for: the member's Discord id and name. The page shows them.
    user_id: Option<String>,
    user_name: Option<String>,
}

fn is_vi(client_id: Option<&str>, client_secret: Option<&str>) -> bool {
    client_id == Some(apps::VI) && client_secret.is_some_and(apps::is_vi)
}

async fn device(State(state): State<AppState>, body: Result<Form<DeviceForm>, FormRejection>) -> Response {
    let Ok(Form(asked)) = body else { return no("invalid_request") };
    if !is_vi(asked.client_id.as_deref(), asked.client_secret.as_deref()) {
        return no("invalid_client");
    }
    let user_id = asked.user_id.as_deref().map(str::trim).filter(|id| (15..=21).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_digit()));
    let (Some(user_id), Some(user_name)) = (user_id, asked.user_name.as_deref().and_then(apps::clean_name)) else { return no("invalid_request") };
    let scopes = apps::known_scopes(asked.scope.as_deref());
    match apps::ask_for_vi(&state, &scopes, user_id, &user_name).await {
        Ok((secret, link)) => {
            let page = format!("{}/dashboard/api", apps::issuer(&state));
            let bits = permissions::as_number(&scopes);
            answer(
                StatusCode::OK,
                json!({
                    "device_code": secret,
                    "user_code": link,
                    "verification_uri": page,
                    "verification_uri_complete": format!("{page}?action=new_key&permissions={bits}&key_name=Vi&key_application_connected=true&request={link}"),
                    "expires_in": apps::QUESTION_SECONDS,
                    "interval": apps::POLL_SECONDS,
                }),
            )
        }
        Err(e) => {
            tracing::error!(error = %e, "Vi's question could not be stored");
            no("server_error")
        }
    }
}

#[derive(Deserialize)]
struct TokenForm {
    grant_type: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
    device_code: Option<String>,
    code: Option<String>,
    code_verifier: Option<String>,
    redirect_uri: Option<String>,
    refresh_token: Option<String>,
    resource: Option<String>,
}

async fn token(State(state): State<AppState>, body: Result<Form<TokenForm>, FormRejection>) -> Response {
    let Ok(Form(asked)) = body else { return no("invalid_request") };
    let (Some(kind), Some(client_id)) = (asked.grant_type.as_deref(), asked.client_id.as_deref()) else { return no("invalid_request") };

    let given = if kind == "urn:ietf:params:oauth:grant-type:device_code" {
        if !is_vi(Some(client_id), asked.client_secret.as_deref()) {
            return no("invalid_client");
        }
        let Some(secret) = asked.device_code.as_deref() else { return no("invalid_request") };
        apps::fetch_for_vi(&state, secret).await
    } else {
        // A client that hears "invalid_client" registers again. That is what it should do when we
        // no longer know it, but not when only its description can't be read right now.
        match apps::client(&state, client_id).await {
            Ok(Some(_)) => {}
            Ok(None) if client_id.starts_with("https://") => return no("temporarily_unavailable"),
            Ok(None) => return no("invalid_client"),
            Err(_) => return no("server_error"),
        }
        if asked.resource.as_deref().is_some_and(|r| !r.trim().is_empty() && !apps::is_our_mcp(r)) {
            return no("invalid_target");
        }
        match kind {
            "authorization_code" => {
                let (Some(code), Some(verifier)) = (asked.code.as_deref(), asked.code_verifier.as_deref()) else { return no("invalid_request") };
                apps::exchange(&state, client_id, code, verifier, asked.redirect_uri.as_deref()).await
            }
            "refresh_token" => {
                let Some(refresh) = asked.refresh_token.as_deref() else { return no("invalid_request") };
                apps::renew(&state, client_id, refresh).await
            }
            _ => return no("unsupported_grant_type"),
        }
    };

    match given {
        Ok(given) => {
            let mut body = json!({ "access_token": given.access, "token_type": "Bearer", "scope": given.scopes.join(" ") });
            if let Some(seconds) = given.expires_in {
                body["expires_in"] = json!(seconds);
            }
            if let Some(refresh) = given.refresh {
                body["refresh_token"] = json!(refresh);
            }
            answer(StatusCode::OK, body)
        }
        Err(No::Because(because)) => no(because),
        Err(No::Failed(e)) => {
            tracing::error!(error = %e, "Handing out a token failed");
            no("server_error")
        }
    }
}

#[derive(Deserialize)]
struct RevokeForm {
    token: Option<String>,
}

async fn revoke(State(state): State<AppState>, body: Result<Form<RevokeForm>, FormRejection>) -> Response {
    let Ok(Form(RevokeForm { token: Some(token) })) = body else { return no("invalid_request") };
    match apps::give_back(&state, token.trim()).await {
        // Also for a token that nobody knows: it can't be used, and that is what was asked for.
        Ok(()) => answer(StatusCode::OK, json!({})),
        Err(e) => {
            tracing::error!(error = %e, "Taking back a token failed");
            no("server_error")
        }
    }
}
