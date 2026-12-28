//! Other people on an app or a game server: the owner invites them by email address, they accept with
//! their own VaultScope account, and then work in the OCD panel with the rights they were given.
//!
//! Who may get at a server is a decision of a person, so API keys can't use any of this.

use std::sync::LazyLock;

use axum::extract::{Path, State};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;
use vaultscope_connectors::ocd_engine::{OcdEngine, PelicanUserAttributes};
use vaultscope_connectors::ocd_guests::RIGHTS;
use vaultscope_connectors::ocd_live::PanelError;

use super::ocd_backups::managed_server;
use crate::activity::by_customer;
use crate::auth::{is_impersonated_session, AuthCustomer};
use crate::error::ApiError;
use crate::middleware::rate_limit::RateLimiter;
use crate::openapi::OkResponse;
use crate::state::AppState;

const MOST_GUESTS: i64 = 10;
/// Each invitation sends an email to an address that anyone can type in.
const MOST_INVITATIONS_A_DAY: i64 = 20;
static INVITATIONS: LazyLock<RateLimiter> = LazyLock::new(|| RateLimiter::new(MOST_INVITATIONS_A_DAY as u32, 24 * 60 * 60));

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_instance_guests, invite_instance_guest))
        .routes(routes!(change_instance_guest, remove_instance_guest))
        .routes(routes!(list_panel_activity))
        .routes(routes!(list_shared_servers))
        .routes(routes!(accept_shared_server, leave_shared_server))
}

#[derive(Debug, Serialize, ToSchema, sqlx::FromRow)]
pub(crate) struct Guest {
    id: Uuid,
    email: String,
    /// `console`, `files`, `backups`, `schedules`, `databases`, `settings`
    rights: Vec<String>,
    created_at: DateTime<Utc>,
    /// Empty until they accept.
    accepted_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub(crate) struct InviteGuest {
    email: String,
    rights: Vec<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub(crate) struct ChangeGuest {
    rights: Vec<String>,
}

/// A server of someone else that this account may work on, or is invited to.
#[derive(Debug, Serialize, ToSchema, sqlx::FromRow)]
pub(crate) struct SharedServer {
    /// Of the invitation, not of the server.
    id: Uuid,
    name: String,
    /// The email address of the owner.
    owner: String,
    app: Option<String>,
    slug: Option<String>,
    rights: Vec<String>,
    accepted: bool,
    /// Where it is in the panel, once accepted.
    panel_url: Option<String>,
    #[serde(skip)]
    #[schema(ignore)]
    resource: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct PanelEntry {
    id: String,
    /// As the panel calls it, such as `server:console.command`.
    event: String,
    /// The email address of the owner or guest who did it. Empty for what was done from this dashboard, by us or by the panel itself.
    by: Option<String>,
    at: String,
    /// The command, the file or whatever else it was about.
    what: Option<String>,
}

fn clean(rights: Vec<String>) -> Result<Vec<String>, ApiError> {
    if rights.iter().any(|r| !RIGHTS.iter().any(|(name, _)| name == r)) {
        return Err(ApiError::BadRequest("One of these permissions isn't known.".into()));
    }
    let known: Vec<String> = RIGHTS.iter().filter(|(name, _)| rights.iter().any(|r| r == name)).map(|(name, _)| name.to_string()).collect();
    if known.is_empty() {
        return Err(ApiError::BadRequest("Choose at least one permission.".into()));
    }
    Ok(known)
}

/// An address that mails can go to: no spaces or line breaks, one `@`, a dot behind it.
fn address(raw: &str) -> Result<String, ApiError> {
    let email = raw.trim().to_lowercase();
    let fine = email.len() <= 254
        && !email.chars().any(|c| c.is_whitespace() || c.is_control() || "<>,;:\"()[]\\".contains(c))
        && email.split_once('@').is_some_and(|(name, host)| !name.is_empty() && !host.contains('@') && host.contains('.') && !host.starts_with('.') && !host.ends_with('.'));
    if fine { Ok(email) } else { Err(ApiError::BadRequest("Enter a valid email address.".into())) }
}

fn explain(e: PanelError) -> ApiError {
    match e {
        PanelError::Busy => ApiError::BadRequest("The server is being installed or restored right now. Try again once that is done.".into()),
        PanelError::TooSoon { .. } => ApiError::BadRequest("That was too often in a short time. Try again in a minute.".into()),
        PanelError::NotConfigured | PanelError::Refused => {
            tracing::error!("The panel refused the client API key for guests: {e}");
            ApiError::BadRequest("Access for others isn't available right now. Please contact support.".into())
        }
        e => {
            tracing::warn!("Guest request failed: {e}");
            ApiError::BadRequest("The OCD panel did not answer. Try again in a minute.".into())
        }
    }
}

/// Everyone who may work on this app or game server, and who is invited to.
#[utoipa::path(
    get,
    path = "/instances/{id}/guests",
    tag = "Storefront OCD",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses((status = 200, body = Vec<Guest>))
)]
pub(crate) async fn list_instance_guests(auth: AuthCustomer, State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<Json<Vec<Guest>>, ApiError> {
    let list = sqlx::query_as(
        "SELECT g.id, g.email, g.rights, g.created_at, g.accepted_at FROM ocd_guests g JOIN services s ON s.id = g.service_id
         WHERE s.id = $1 AND s.customer_id = $2 ORDER BY g.created_at",
    )
    .bind(id)
    .bind(auth.0.sub)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(list))
}

/// Invites someone. They get an email and accept in their own dashboard.
#[utoipa::path(
    post,
    path = "/instances/{id}/guests",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = InviteGuest,
    responses((status = 200, body = OkResponse), (status = 400, body = crate::openapi::ErrorResponse))
)]
pub(crate) async fn invite_instance_guest(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<InviteGuest>,
) -> Result<Json<OkResponse>, ApiError> {
    if is_impersonated_session(&auth.0) {
        return Err(ApiError::ForbiddenMsg("Only the customer can let others in.".into()));
    }
    let (email, rights) = (address(&payload.email)?, clean(payload.rights)?);
    let (_, srv, ..) = managed_server(&state, auth.0.sub, id).await?;
    let (own, verified): (String, bool) = sqlx::query_as("SELECT email, email_verified FROM customers WHERE id = $1").bind(auth.0.sub).fetch_one(&state.db).await?;
    if !verified {
        return Err(ApiError::BadRequest("Please confirm your email address first.".into()));
    }
    if own.eq_ignore_ascii_case(&email) {
        return Err(ApiError::BadRequest("This is your own address.".into()));
    }
    let sent: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM activity_log WHERE actor_id = $1 AND action = 'guest_invited' AND created_at > now() - interval '1 day'",
    )
    .bind(auth.0.sub)
    .fetch_one(&state.db)
    .await?;
    // The activity is written a moment later, so many at once are counted here.
    if sent >= MOST_INVITATIONS_A_DAY || !INVITATIONS.check(&auth.0.sub.to_string()) {
        return Err(ApiError::BadRequest("You have sent many invitations today. Try again tomorrow.".into()));
    }
    let made = sqlx::query(
        "INSERT INTO ocd_guests (id, service_id, email, rights)
         SELECT $1, $2, $3, $4 WHERE (SELECT count(*) FROM ocd_guests WHERE service_id = $2) < $5
         ON CONFLICT (service_id, email) DO NOTHING",
    )
    .bind(Uuid::now_v7())
    .bind(id)
    .bind(&email)
    .bind(&rights)
    .bind(MOST_GUESTS)
    .execute(&state.db)
    .await?;
    if made.rows_affected() == 0 {
        let there: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM ocd_guests WHERE service_id = $1 AND email = $2)").bind(id).bind(&email).fetch_one(&state.db).await?;
        return Err(ApiError::BadRequest(if there { "This person is invited already.".into() } else { "Up to 10 people can have access to a server.".into() }));
    }
    by_customer(&state, &auth.0, "services", "guest_invited", id, format!("Invited {email} to \"{}\"", srv.name));
    // Nothing in it was typed by the customer but both addresses, so it can't be used to send others a text.
    let link = format!("{}/dashboard", state.config.storefront_url.trim_end_matches('/'));
    let body = format!(
        "Hello,\n\n{own} invites you to help with a server at VaultScope.\n\nSign in with this email address, or create a free account with it, and accept the invitation there:\n{link}\n\nIf you don't know the sender, ignore this email. Nothing happens then.\n\nVaultScope\n\n---\n\nHallo,\n\n{own} lädt Sie ein, bei einem Server bei VaultScope mitzuhelfen.\n\nMelden Sie sich mit dieser E-Mail-Adresse an, oder erstellen Sie damit ein kostenloses Konto, und nehmen Sie die Einladung dort an:\n{link}\n\nWenn Sie den Absender nicht kennen, ignorieren Sie diese E-Mail. Dann passiert nichts.\n\nVaultScope"
    );
    tokio::spawn(async move {
        crate::mailer::send_email(&state, &email, "An invitation to a server at VaultScope", &body, None).await;
    });
    Ok(Json(OkResponse { ok: true }))
}

/// One guest of a server of this customer: address, and their user in the panel.
async fn guest_of(state: &AppState, customer: Uuid, service: Uuid, guest: Uuid) -> Result<(String, Option<String>), ApiError> {
    sqlx::query_as(
        "SELECT g.email, g.panel_user FROM ocd_guests g JOIN services s ON s.id = g.service_id WHERE g.id = $1 AND s.id = $2 AND s.customer_id = $3",
    )
    .bind(guest)
    .bind(service)
    .bind(customer)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::NotFound("This person doesn't have access any more.".into()))
}

/// Changes what someone may do. It counts at once.
#[utoipa::path(
    put,
    path = "/instances/{id}/guests/{guest}",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID"), ("guest" = Uuid, Path, description = "Guest ID")),
    request_body = ChangeGuest,
    responses((status = 200, body = OkResponse), (status = 404, body = crate::openapi::ErrorResponse))
)]
pub(crate) async fn change_instance_guest(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path((id, guest)): Path<(Uuid, Uuid)>,
    Json(payload): Json<ChangeGuest>,
) -> Result<Json<OkResponse>, ApiError> {
    if is_impersonated_session(&auth.0) {
        return Err(ApiError::ForbiddenMsg("Only the customer can let others in.".into()));
    }
    let rights = clean(payload.rights)?;
    let (email, panel_user) = guest_of(&state, auth.0.sub, id, guest).await?;
    let (engine, srv, _, identifier) = managed_server(&state, auth.0.sub, id).await?;
    if let Some(user) = panel_user {
        engine.change_guest(&identifier, &user, &rights).await.map_err(explain)?;
    }
    sqlx::query("UPDATE ocd_guests SET rights = $2 WHERE id = $1").bind(guest).bind(&rights).execute(&state.db).await?;
    by_customer(&state, &auth.0, "services", "guest_changed", id, format!("Changed what {email} may do with \"{}\"", srv.name));
    Ok(Json(OkResponse { ok: true }))
}

/// Takes the access away, or the invitation back.
#[utoipa::path(
    delete,
    path = "/instances/{id}/guests/{guest}",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID"), ("guest" = Uuid, Path, description = "Guest ID")),
    responses((status = 200, body = OkResponse), (status = 404, body = crate::openapi::ErrorResponse))
)]
pub(crate) async fn remove_instance_guest(auth: AuthCustomer, State(state): State<AppState>, Path((id, guest)): Path<(Uuid, Uuid)>) -> Result<Json<OkResponse>, ApiError> {
    let (email, panel_user) = guest_of(&state, auth.0.sub, id, guest).await?;
    if let Some(user) = panel_user {
        dismiss(&state, id, &user).await?;
    }
    sqlx::query("DELETE FROM ocd_guests WHERE id = $1").bind(guest).execute(&state.db).await?;
    by_customer(&state, &auth.0, "services", "guest_removed", id, format!("Took the access of {email} away"));
    Ok(Json(OkResponse { ok: true }))
}

/// The servers of others an account has access to: the service, and the account's user in the panel.
pub(crate) async fn memberships(db: &mut sqlx::PgConnection, customer: Uuid) -> Result<Vec<(Uuid, String)>, sqlx::Error> {
    sqlx::query_as("SELECT service_id, panel_user FROM ocd_guests WHERE customer_id = $1 AND panel_user IS NOT NULL").bind(customer).fetch_all(db).await
}

/// Ends them, once the account is gone. Its panel user would otherwise keep its rights and its keys there.
pub(crate) fn end_memberships(state: &AppState, all: Vec<(Uuid, String)>) {
    let state = state.clone();
    tokio::spawn(async move {
        for (service, user) in all {
            if let Err(e) = dismiss(&state, service, &user).await {
                tracing::error!(%service, panel_user = %user, error = ?e, "could not end the panel access of a deleted account, remove it in the panel");
            }
        }
    });
}

/// Shuts a guest out of the panel. Also possible while the server is paused; a server that is gone has no guests.
async fn dismiss(state: &AppState, service: Uuid, user: &str) -> Result<(), ApiError> {
    let resource: Option<String> = sqlx::query_scalar("SELECT provider_resource_id FROM services WHERE id = $1 AND status::text <> 'terminated'")
        .bind(service)
        .fetch_optional(&state.db)
        .await?;
    let Some(resource) = resource else { return Ok(()) };
    let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
    let identifier = identifier_of(&engine, &resource).await?;
    engine.dismiss_guest(&identifier, user).await.map_err(explain)
}

/// How the panel's client API calls a server. Older ones are kept with their number only.
async fn identifier_of(engine: &OcdEngine, resource: &str) -> Result<String, ApiError> {
    if let Some(identifier) = engine.parse_pelican_identifier(resource) {
        return Ok(identifier.to_string());
    }
    let server = engine.parse_pelican_server_id(resource).ok_or_else(|| ApiError::BadRequest("This server isn't on our platform.".into()))?;
    Ok(engine.server_link(server).await?.uuid.chars().take(8).collect())
}

/// What was done on this server in the panel lately, by whom.
#[utoipa::path(
    get,
    path = "/instances/{id}/panel-activity",
    tag = "Storefront OCD",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses((status = 200, description = "The latest 50 entries, newest first", body = Vec<PanelEntry>))
)]
pub(crate) async fn list_panel_activity(auth: AuthCustomer, State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<Json<Vec<PanelEntry>>, ApiError> {
    let (engine, _, _, identifier) = managed_server(&state, auth.0.sub, id).await?;
    let events = engine.panel_events(&identifier).await.map_err(explain)?;
    // Our own staff and accounts of the platform stay unnamed.
    let known: Vec<String> = sqlx::query_scalar(
        "SELECT lower(c.email) FROM services s JOIN customers c ON c.id = s.customer_id WHERE s.id = $1
         UNION SELECT lower(c.email) FROM ocd_guests g JOIN customers c ON c.id = g.customer_id WHERE g.service_id = $1
         UNION SELECT email FROM ocd_guests WHERE service_id = $1",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(
        events
            .into_iter()
            .map(|e| PanelEntry { by: e.by.filter(|by| known.contains(&by.to_lowercase())), id: e.id, event: e.event, at: e.at, what: e.what })
            .collect(),
    ))
}

/// The confirmed address of this account. Without one nothing can be shared with it.
async fn confirmed(state: &AppState, customer: Uuid) -> Result<Option<String>, ApiError> {
    Ok(sqlx::query_scalar("SELECT lower(email) FROM customers WHERE id = $1 AND email_verified AND status::text = 'active' AND lifecycle_state = 'active'")
        .bind(customer)
        .fetch_optional(&state.db)
        .await?)
}

const SHARED: &str = "SELECT g.id, s.name, o.email AS owner, t.name AS app, s.ocd_template_slug AS slug, g.rights,
        g.customer_id IS NOT NULL AS accepted, NULL::text AS panel_url, s.provider_resource_id AS resource
     FROM ocd_guests g
     JOIN services s ON s.id = g.service_id
     JOIN customers o ON o.id = s.customer_id
     LEFT JOIN ocd_app_templates t ON t.slug = s.ocd_template_slug
     WHERE s.status::text = 'running' AND s.customer_id <> $1 AND (g.customer_id = $1 OR (g.customer_id IS NULL AND g.email = $2))";

/// Servers of others that this account may work on or is invited to.
#[utoipa::path(
    get,
    path = "/shared",
    tag = "Storefront OCD",
    security(("bearer_auth" = [])),
    responses((status = 200, body = Vec<SharedServer>))
)]
pub(crate) async fn list_shared_servers(auth: AuthCustomer, State(state): State<AppState>) -> Result<Json<Vec<SharedServer>>, ApiError> {
    let email = confirmed(&state, auth.0.sub).await?;
    let mut list: Vec<SharedServer> = sqlx::query_as(&format!("{SHARED} ORDER BY g.created_at")).bind(auth.0.sub).bind(email).fetch_all(&state.db).await?;
    if list.iter().any(|s| s.accepted) {
        let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
        for s in list.iter_mut().filter(|s| s.accepted) {
            s.panel_url = engine.parse_pelican_identifier(&s.resource).map(|ident| format!("{}/server/{ident}", engine.pelican_url));
        }
    }
    Ok(Json(list))
}

/// Accepts an invitation. The server is then in the panel of this account.
#[utoipa::path(
    post,
    path = "/shared/{id}",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Invitation ID")),
    responses((status = 200, body = OkResponse), (status = 404, body = crate::openapi::ErrorResponse))
)]
pub(crate) async fn accept_shared_server(auth: AuthCustomer, State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<Json<OkResponse>, ApiError> {
    if is_impersonated_session(&auth.0) {
        return Err(ApiError::ForbiddenMsg("Only the customer can accept this.".into()));
    }
    let gone = || ApiError::NotFound("This invitation doesn't exist any more.".into());
    let email = confirmed(&state, auth.0.sub).await?.ok_or_else(|| ApiError::BadRequest("Please confirm your email address first.".into()))?;
    let one: SharedServer = sqlx::query_as(&format!("{SHARED} AND g.id = $3")).bind(auth.0.sub).bind(&email).bind(id).fetch_optional(&state.db).await?.ok_or_else(gone)?;
    if one.accepted {
        return Ok(Json(OkResponse { ok: true }));
    }
    let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
    let identifier = identifier_of(&engine, &one.resource).await?;
    let user = panel_account(&state, &engine, auth.0.sub, &email).await?;
    let panel_user = engine.admit_guest(&identifier, &user.email, &one.rights).await.map_err(explain)?;
    // Taken back in the meantime: then nobody may stay in the panel.
    let kept: Option<(Uuid, Vec<String>)> = sqlx::query_as(
        "UPDATE ocd_guests SET customer_id = $2, panel_user = $3, accepted_at = now() WHERE id = $1 AND customer_id IS NULL RETURNING service_id, rights",
    )
    .bind(id)
    .bind(auth.0.sub)
    .bind(&panel_user)
    .fetch_optional(&state.db)
    .await?;
    let Some((service, rights)) = kept else {
        let mine: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM ocd_guests WHERE id = $1 AND customer_id = $2)").bind(id).bind(auth.0.sub).fetch_one(&state.db).await?;
        if mine {
            return Ok(Json(OkResponse { ok: true }));
        }
        engine.dismiss_guest(&identifier, &panel_user).await.map_err(explain)?;
        return Err(gone());
    };
    if rights != one.rights {
        engine.change_guest(&identifier, &panel_user, &rights).await.map_err(explain)?;
    }
    let owner: Uuid = sqlx::query_scalar("SELECT customer_id FROM services WHERE id = $1").bind(service).fetch_one(&state.db).await?;
    // In the account of the owner, so that they see it.
    if let Err(e) = crate::activity::record(&state.db, Some(owner), vaultscope_db::models::ActorType::Customer, &email, "services", "guest_accepted", &service.to_string(), &format!("{email} accepted the invitation")).await {
        tracing::warn!("Failed to write activity_log: {e}");
    }
    Ok(Json(OkResponse { ok: true }))
}

/// The account of a customer in the panel, under their VaultScope login. Made if there is none.
pub(super) async fn panel_account(state: &AppState, engine: &OcdEngine, customer: Uuid, email: &str) -> Result<PelicanUserAttributes, ApiError> {
    let username: Option<String> = sqlx::query_scalar("SELECT username FROM customers WHERE id = $1").bind(customer).fetch_one(&state.db).await?;
    let username = username.unwrap_or_default();
    let name = if username.trim().is_empty() { email.split('@').next().unwrap_or("vsuser").to_string() } else { username };
    let customer = customer.to_string();
    let user = match engine.ensure_user(&customer, email, &name, None, None).await {
        Ok(user) if user.email.eq_ignore_ascii_case(email) => Ok(user),
        Ok(_) => engine.sync_user_credentials(&customer, email, &name, None, None).await,
        Err(e) => Err(e),
    }
    .map_err(|e| {
        tracing::warn!(%customer, error = %e, "no panel account for a customer");
        ApiError::BadRequest("Your OCD panel account could not be prepared. Please contact support.".into())
    })?;
    if user.root_admin || user.external_id.as_deref() != Some(customer.as_str()) {
        return Err(ApiError::BadRequest("Your OCD panel account could not be matched. Please contact support.".into()));
    }
    Ok(user)
}

/// Declines an invitation, or gives the access back.
#[utoipa::path(
    delete,
    path = "/shared/{id}",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Invitation ID")),
    responses((status = 200, body = OkResponse), (status = 404, body = crate::openapi::ErrorResponse))
)]
pub(crate) async fn leave_shared_server(auth: AuthCustomer, State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<Json<OkResponse>, ApiError> {
    let email = confirmed(&state, auth.0.sub).await?;
    let (service, panel_user): (Uuid, Option<String>) = sqlx::query_as(
        "SELECT service_id, panel_user FROM ocd_guests WHERE id = $1 AND (customer_id = $2 OR (customer_id IS NULL AND email = $3))",
    )
    .bind(id)
    .bind(auth.0.sub)
    .bind(email)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::NotFound("This invitation doesn't exist any more.".into()))?;
    if let Some(user) = panel_user {
        dismiss(&state, service, &user).await?;
    }
    sqlx::query("DELETE FROM ocd_guests WHERE id = $1").bind(id).execute(&state.db).await?;
    Ok(Json(OkResponse { ok: true }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_and_rights_are_checked() {
        assert_eq!(address(" Kim@Example.com ").unwrap(), "kim@example.com");
        for wrong in ["", "kim", "@example.com", "kim@example", "kim@a@b.de", "kim@example.com\nBcc: x@y.de", "<kim@example.com>", "a@.de"] {
            assert!(address(wrong).is_err(), "{wrong}");
        }
        assert_eq!(clean(vec!["files".into(), "console".into(), "files".into()]).unwrap(), ["console", "files"]);
        assert!(clean(vec![]).is_err() && clean(vec!["owner".into()]).is_err());
    }
}
