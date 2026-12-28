pub mod activity;
pub mod alerts;
pub mod api_keys;
pub mod billing;
pub mod blog;
pub mod catalog;
pub mod discord;
pub mod config;
pub mod dedicated;
pub mod first_steps;
pub mod firewalls;
pub mod forum;
pub mod invoices;
pub mod meta;
pub mod notices;
pub mod ocd;
pub mod backup_copies;
pub mod ocd_backups;
pub mod ocd_files;
pub mod ocd_guests;
pub mod ocd_schedules;
pub mod ocd_startup;
pub mod ocd_variables;
pub mod ocd_addresses;
pub mod ocd_moves;
pub mod ocd_updates;
pub mod ocd_usage;
pub mod options;
pub mod orders;
pub mod partners;
pub mod email_change;
pub mod profile;
pub mod servers;
pub mod services;
pub mod sessions;
pub mod ssh_keys;
pub mod server_backups;
pub mod storage_shares;
pub mod storage;
pub mod ticket_offers;
pub mod tickets;
pub mod transfers;

use axum::body::Body;
use axum::extract::State;
use axum::http::{header::AUTHORIZATION, Method, Request};
use axum::middleware::Next;
use axum::response::Response;
use utoipa_axum::router::OpenApiRouter;

use crate::auth::{
    is_api_key_authorized, permissions, is_impersonated_route_allowed, is_impersonated_session, jwt,
    starts_like_a_key, verify_customer_api_key_db, Audience, AuthenticatedApiKey,
};
use crate::error::ApiError;
use crate::state::AppState;

async fn api_key_scope_middleware(
    State(state): State<AppState>,
    mut req: Request<Body>,
    next: Next,
) -> Result<Response, ApiError> {
    let cached = req.extensions().get::<AuthenticatedApiKey>().cloned();
    let verified = if let Some(v) = cached {
        Some(v)
    } else {
        let token = req
            .headers()
            .get(AUTHORIZATION)
            .and_then(|h| h.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::trim)
            .filter(|t| starts_like_a_key(t))
            .map(str::to_string);

        if let Some(tok) = token {
            let v = verify_customer_api_key_db(&state.db, &tok).await?;
            req.extensions_mut().insert(v.clone());
            Some(v)
        } else {
            None
        }
    };

    if let Some(mut v) = verified {
        let via_mcp = permissions::is_mcp_gateway_request(
            req.headers()
                .get(permissions::MCP_GATEWAY_HEADER)
                .and_then(|h| h.to_str().ok()),
        );
        if via_mcp {
            if let Some(client) = req.headers().get(permissions::MCP_CLIENT_HEADER).and_then(|h| h.to_str().ok()) {
                crate::apps::seen_with(state.db.clone(), v.key_id, client);
            }
        }
        if !permissions::channel_allowed(&v.channels, via_mcp) {
            return Err(ApiError::ForbiddenMsg(if via_mcp {
                "This API key is not enabled for MCP. Enable the MCP channel on the key under Dashboard > API keys.".into()
            } else {
                "This API key is restricted to the VaultScope MCP server and cannot call the REST API directly.".into()
            }));
        }
        if !is_api_key_authorized(req.method(), req.uri().path(), &v.scopes) {
            return Err(ApiError::ForbiddenMsg(
                "This API key does not have the permission required for this request.".into(),
            ));
        }
        if let Some(reach) = &v.reach {
            v.only = Some(crate::auth::reach::check(&state, v.claims.sub, reach, req.method(), req.uri().path()).await?);
            req.extensions_mut().insert(v.clone());
        }
        let (checked, yes) = crate::auth::approval::check(&state, &v, req).await?;
        req = checked;
        if let Some(yes) = yes {
            let answer = next.run(req).await;
            if answer.status().is_client_error() {
                crate::auth::approval::give_back(&state, yes).await;
            }
            return Ok(answer);
        }
    } else {
        let session_tok = req
            .headers()
            .get(AUTHORIZATION)
            .and_then(|h| h.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::trim)
            .filter(|t| !starts_like_a_key(t))
            .map(str::to_string)
            .or_else(|| {
                crate::auth::extract_cookie(req.headers(), crate::auth::SESSION_COOKIE_STOREFRONT)
            });

        if let Some(tok) = session_tok {
            if let Ok(claims) = jwt::verify(&tok, &state.config.jwt_secret, Audience::Storefront) {
                if is_impersonated_session(&claims)
                    && !is_impersonated_route_allowed(req.method(), req.uri().path())
                {
                    return Err(ApiError::Forbidden);
                }
                if crate::support::only_looks(&claims) && !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
                    return Err(ApiError::ForbiddenMsg("This support session is only for looking. Nothing was changed.".into()));
                }
                if is_impersonated_session(&claims) {
                    crate::support::looked_at(&state, &claims, req.method(), req.uri().path());
                }
            }
        }
    }

    Ok(next.run(req).await)
}

pub fn routes(state: &AppState) -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .nest("/ssh-keys", ssh_keys::keys())
        .nest("/scripts", ssh_keys::scripts())
        .nest("/activity", activity::routes())
        .nest("/alerts", alerts::routes())
        .nest("/api-keys", api_keys::routes())
        .nest("/billing", billing::routes())
        .nest("/blog", blog::routes())
        .nest("/catalog", catalog::routes())
        .nest("/config", config::routes())
        .nest("/dedicated", dedicated::routes())
        .nest("/discord", discord::routes())
        .nest("/first-steps", first_steps::routes())
        .nest("/forum", forum::routes())
        .nest("/invoices", invoices::routes())
        .nest("/meta", meta::routes())
        .nest("/notices", notices::routes())
        .nest("/sessions", sessions::routes())
        .nest("/ocd", ocd::routes().merge(ocd_usage::routes()).merge(ocd_backups::routes()).merge(backup_copies::routes()).merge(ocd_files::routes()).merge(ocd_schedules::routes()).merge(ocd_guests::routes()).merge(ocd_startup::routes()).merge(ocd_variables::routes()).merge(ocd_addresses::routes()).merge(ocd_updates::routes()).merge(ocd_moves::routes()))
        .nest("/options", options::routes())
        .nest("/orders", orders::routes())
        .nest("/partners", partners::routes())
        .nest("/ps", partners::routes())
        .nest("/profile", profile::routes())
        .nest("/services", services::routes().merge(servers::routes()).merge(storage::routes()).merge(storage_shares::routes()).merge(server_backups::routes()).merge(transfers::routes()).merge(firewalls::of_a_server()))
        .nest("/sso/ocd", crate::routes::ocd_sso::storefront_routes())
        .nest("/firewalls", firewalls::routes())
        .nest("/transfers", transfers::receiving())
        .nest("/tickets", tickets::routes().merge(ticket_offers::routes()))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            api_key_scope_middleware,
        ))
}
