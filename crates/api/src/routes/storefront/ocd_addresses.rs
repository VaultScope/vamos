//! What is behind the addresses of an app: their DNS records and certificate as they are right
//! now, and a name and password that the ingress asks for first.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use axum::extract::{Path, State};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;
use vaultscope_connectors::domain_check::{certificate, look, Certificate, RecordCheck, Wanted};
use vaultscope_db::models::{OcdDomain, Service};

use super::ocd::{game_route_for_service, require_running_ocd_service};
use crate::activity::by_customer;
use crate::auth::AuthCustomer;
use crate::error::ApiError;
use crate::openapi::{ErrorResponse, OkResponse};
use crate::servers::Kept;
use crate::state::AppState;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(check_domain)).routes(routes!(get_web_login, set_web_login, remove_web_login))
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct DomainCheck {
    /// Null while DNS can't be asked.
    records: Option<Vec<RecordCheck>>,
    /// Null while there is none. Game servers have none.
    certificate: Option<Certificate>,
}

/// The DNS records and the certificate of an address as they are right now
#[utoipa::path(
    get,
    path = "/domains/{domain_id}/check",
    tag = "Storefront OCD",
    security(("bearer_auth" = [])),
    params(("domain_id" = Uuid, Path, description = "OCD Domain ID")),
    responses((status = 200, body = DomainCheck), (status = 404, body = ErrorResponse))
)]
pub(crate) async fn check_domain(auth: AuthCustomer, State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<Json<DomainCheck>, ApiError> {
    let domain: OcdDomain = sqlx::query_as("SELECT * FROM ocd_domains WHERE id = $1 AND customer_id = $2")
        .bind(id)
        .bind(auth.0.sub)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("OCD domain configuration not found".into()))?;
    let service: Service = sqlx::query_as("SELECT * FROM services WHERE id = $1 AND customer_id = $2").bind(domain.service_id).bind(auth.0.sub).fetch_one(&state.db).await?;
    let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
    let own = domain.domain_type == "custom_domain";
    let game = if domain.routing_mode == "game" { game_route_for_service(&state.db, &service).await? } else { None };
    let host = format!("fsn1.{}", engine.base_domain);
    let wanted = Wanted {
        domain: &domain.domain,
        host: (own && game.is_none()).then_some(host.as_str()),
        ipv4: game.as_ref().map_or(engine.cloudflare_target_ip.as_str(), |g| g.ip.as_str()),
        proof: (own && !domain.dns_verified).then_some((domain.verification_record_name.as_str(), domain.verification_record_value.as_str())),
        srv: game.as_ref().and_then(|g| Some((g.srv_service.as_deref()?, g.port))),
    };
    let client = reqwest::Client::builder().timeout(Duration::from_secs(6)).build().map_err(|e| ApiError::Internal(e.to_string()))?;
    let shown = async {
        // Asked at the ingress itself, so this doesn't depend on what DNS says.
        match (engine.cloudflare_target_ip.parse::<IpAddr>(), domain.routing_mode.as_str()) {
            (Ok(ip), "https") => certificate(&domain.domain, SocketAddr::new(ip, ingress_port())).await,
            _ => None,
        }
    };
    let (records, certificate) = tokio::join!(look(&client, &wanted), shown);
    Ok(Json(DomainCheck { records, certificate }))
}

/// Another one only in tests.
fn ingress_port() -> u16 {
    std::env::var("OCD_INGRESS_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(443)
}

// ── A password in front of an app ───────────────────────────────────────────

/// When the ingress last fetched its routes and said that it knows logins.
static FETCHED: Kept<DateTime<Utc>> = Kept::new();
/// It fetches them every minute.
const GONE_AFTER: Duration = Duration::from_secs(10 * 60);

pub(super) fn ingress_knows_logins() {
    FETCHED.keep("", Utc::now());
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct WebLogin {
    /// Null while the app is open to everybody.
    username: Option<String>,
    /// The ingress asks for it already. That takes up to a minute.
    in_force: bool,
    /// False while passwords can't be set.
    available: bool,
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct NewWebLogin {
    /// Letters, digits, dots, hyphens and underscores
    username: String,
    /// 8 to 72 characters
    password: String,
}

fn username(raw: &str) -> Option<&str> {
    let name = raw.trim();
    ((1..=32).contains(&name.len()) && name.starts_with(|c: char| c.is_ascii_alphanumeric()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))).then_some(name)
}

/// The name that has to be entered before the app opens. The password is never shown.
#[utoipa::path(
    get,
    path = "/instances/{id}/web-login",
    tag = "Storefront OCD",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses((status = 200, body = WebLogin), (status = 404, body = ErrorResponse))
)]
pub(crate) async fn get_web_login(auth: AuthCustomer, State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<Json<WebLogin>, ApiError> {
    require_running_ocd_service(&state.db, id, auth.0.sub).await?;
    let login: Option<(String, DateTime<Utc>)> = sqlx::query_as("SELECT username, updated_at FROM service_web_logins WHERE service_id = $1").bind(id).fetch_optional(&state.db).await?;
    let fetched = FETCHED.newer_than("", GONE_AFTER);
    Ok(Json(WebLogin {
        in_force: login.as_ref().zip(fetched).is_some_and(|((_, set), fetched)| fetched > *set),
        username: login.map(|l| l.0),
        available: fetched.is_some(),
    }))
}

/// Asks everybody who opens the app for a name and a password first
///
/// It counts for all addresses of the app, but not for its IP address and port.
#[utoipa::path(
    put,
    path = "/instances/{id}/web-login",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = NewWebLogin,
    responses((status = 200, body = OkResponse), (status = 400, body = ErrorResponse), (status = 404, body = ErrorResponse))
)]
pub(crate) async fn set_web_login(auth: AuthCustomer, State(state): State<AppState>, Path(id): Path<Uuid>, Json(new): Json<NewWebLogin>) -> Result<Json<OkResponse>, ApiError> {
    let (service, _) = require_running_ocd_service(&state.db, id, auth.0.sub).await?;
    if game_route_for_service(&state.db, &service).await?.is_some() {
        return Err(ApiError::BadRequest("Game servers have a password of their own.".into()));
    }
    if FETCHED.newer_than("", GONE_AFTER).is_none() {
        return Err(ApiError::BadRequest("Passwords can't be set right now. Try again later.".into()));
    }
    let Some(name) = username(&new.username) else {
        return Err(ApiError::BadRequest("The name can have letters, digits, dots, hyphens and underscores, up to 32 characters.".into()));
    };
    // bcrypt ignores what comes after 72 bytes.
    if new.password.chars().count() < 8 || new.password.len() > 72 || new.password.chars().any(char::is_control) {
        return Err(ApiError::BadRequest("The password needs 8 to 72 characters.".into()));
    }
    let password = new.password;
    let hash = tokio::task::spawn_blocking(move || bcrypt::hash(password, 10)).await.ok().and_then(Result::ok).ok_or_else(|| ApiError::Internal("bcrypt failed".into()))?;
    sqlx::query("INSERT INTO service_web_logins (service_id, username, password_hash) VALUES ($1, $2, $3) ON CONFLICT (service_id) DO UPDATE SET username = EXCLUDED.username, password_hash = EXCLUDED.password_hash, updated_at = now()")
        .bind(id)
        .bind(name)
        .bind(hash)
        .execute(&state.db)
        .await?;
    by_customer(&state, &auth.0, "services", "web_login_set", id, format!("Protected \"{}\" with a password", service.name));
    Ok(Json(OkResponse { ok: true }))
}

/// Opens the app to everybody again
#[utoipa::path(
    delete,
    path = "/instances/{id}/web-login",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses((status = 200, body = OkResponse), (status = 404, body = ErrorResponse))
)]
pub(crate) async fn remove_web_login(auth: AuthCustomer, State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<Json<OkResponse>, ApiError> {
    let (service, _) = require_running_ocd_service(&state.db, id, auth.0.sub).await?;
    if sqlx::query("DELETE FROM service_web_logins WHERE service_id = $1").bind(id).execute(&state.db).await?.rows_affected() > 0 {
        by_customer(&state, &auth.0, "services", "web_login_removed", id, format!("Removed the password in front of \"{}\"", service.name));
    }
    Ok(Json(OkResponse { ok: true }))
}

#[cfg(test)]
mod tests {
    use super::username;

    #[test]
    fn a_name_can_stand_in_the_configuration_of_the_ingress() {
        assert_eq!(username(" team-1.a_b "), Some("team-1.a_b"));
        for bad in ["", "a b", "a{", "a\nb", "-a", "ä", &"a".repeat(33)] {
            assert_eq!(username(bad), None, "{bad:?}");
        }
    }
}
