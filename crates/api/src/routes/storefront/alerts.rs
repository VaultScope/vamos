//! Where a customer gets alerts: by email, on Discord, on their phone with ntfy, or as a webhook.

use axum::extract::{Path, State};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;
use vaultscope_common::crypto::{encrypt_secret_string, generate_random_secret};

use crate::activity::by_customer;
use crate::alerts::{note, ntfy_topic, send, Channel, Message, EVENTS};
use crate::auth::AuthCustomer;
use crate::error::ApiError;
use crate::openapi::{ErrorResponse, OkResponse};
use crate::outbound_webhooks::{url_hint, validate_discord_url};
use crate::state::AppState;

const MOST: i64 = 10;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(list_alerts, add_alert)).routes(routes!(change_alert, delete_alert)).routes(routes!(test_alert))
}

#[derive(Debug, Serialize, ToSchema, sqlx::FromRow)]
pub(crate) struct AlertChannel {
    id: Uuid,
    /// `email`, `discord` (a webhook of a channel), `discord_dm`, `ntfy` or `webhook`
    kind: String,
    /// Where it goes, shortened: the whole address is a secret.
    hint: String,
    /// `storage`, `crash`, `backup`, `invoice`
    events: Vec<String>,
    /// How full a storage has to be, in percent.
    storage_percent: i32,
    enabled: bool,
    last_sent_at: Option<DateTime<Utc>>,
    /// Why the last message didn't arrive: `unreachable`, `refused`, `gone`, `too_many`, `not_linked` or `closed`.
    last_problem: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct Alerts {
    channels: Vec<AlertChannel>,
    /// The linked Discord account, if messages can be sent to it.
    discord: Option<String>,
    /// Whether our bot can write to people on Discord at all.
    discord_available: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
pub(crate) struct NewAlertChannel {
    kind: String,
    /// The address of the Discord webhook, the ntfy topic or the webhook.
    url: Option<String>,
    /// An access token, for an ntfy topic that needs one.
    token: Option<String>,
    events: Vec<String>,
    storage_percent: Option<i32>,
    /// `en` or `de`: what the messages are written in.
    language: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct AddedAlertChannel {
    channel: AlertChannel,
    /// What the messages of a webhook are signed with. Shown only once.
    secret: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub(crate) struct AlertChannelChange {
    events: Option<Vec<String>>,
    storage_percent: Option<i32>,
    enabled: Option<bool>,
    language: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct AlertTest {
    sent: bool,
    /// As `last_problem` of the channel.
    problem: Option<String>,
}

const CHANNEL: &str = "id, kind, hint, events, storage_percent, enabled, last_sent_at, last_problem";

fn gone() -> ApiError {
    ApiError::NotFound("This alert doesn't exist any more.".into())
}

fn chosen(kind: &str, events: &[String]) -> Result<Vec<String>, ApiError> {
    let chosen: Vec<String> = EVENTS.iter().filter(|e| events.iter().any(|w| w == *e)).map(|e| e.to_string()).collect();
    if chosen.is_empty() || events.iter().any(|e| !EVENTS.contains(&e.as_str())) {
        return Err(ApiError::BadRequest("Choose what you want to be told about.".into()));
    }
    if kind == "email" && chosen.iter().any(|e| e == "invoice") {
        return Err(ApiError::BadRequest("Invoices always reach you by email.".into()));
    }
    Ok(chosen)
}

fn percent(value: i32) -> Result<i32, ApiError> {
    (50..=99).contains(&value).then_some(value).ok_or_else(|| ApiError::BadRequest("Choose between 50 and 99 percent.".into()))
}

fn language(value: &str) -> Result<&str, ApiError> {
    matches!(value, "en" | "de").then_some(value).ok_or_else(|| ApiError::BadRequest("The language is en or de.".into()))
}

/// The ways a customer gets alerts.
#[utoipa::path(get, path = "/", tag = "Storefront Alerts", security(("bearer_auth" = [])), responses((status = 200, body = Alerts)))]
pub(crate) async fn list_alerts(auth: AuthCustomer, State(state): State<AppState>) -> Result<Json<Alerts>, ApiError> {
    let channels = sqlx::query_as(&format!("SELECT {CHANNEL} FROM customer_alert_channels WHERE customer_id = $1 ORDER BY created_at"))
        .bind(auth.0.sub)
        .fetch_all(&state.db)
        .await?;
    let discord_available = crate::discord_roles::DiscordConfig::load(&state).await.can_write();
    let discord: Option<String> =
        sqlx::query_scalar("SELECT discord_username FROM discord_links WHERE customer_id = $1").bind(auth.0.sub).fetch_optional(&state.db).await?;
    Ok(Json(Alerts { channels, discord: discord.filter(|_| discord_available), discord_available }))
}

/// Adds a way to get alerts.
#[utoipa::path(
    post,
    path = "/",
    tag = "Storefront Alerts",
    security(("bearer_auth" = [])),
    request_body = NewAlertChannel,
    responses((status = 200, body = AddedAlertChannel), (status = 400, description = "An address that can't be used", body = ErrorResponse))
)]
pub(crate) async fn add_alert(auth: AuthCustomer, State(state): State<AppState>, Json(new): Json<NewAlertChannel>) -> Result<Json<AddedAlertChannel>, ApiError> {
    let customer = auth.0.sub;
    let events = chosen(&new.kind, &new.events)?;
    let storage_percent = percent(new.storage_percent.unwrap_or(90))?;
    let language = language(&new.language)?;
    let url = new.url.as_deref().map(str::trim).filter(|u| !u.is_empty() && u.len() <= 1000);
    let need = |what: &str| ApiError::BadRequest(what.into());

    let (address, hint, secret, shown) = match new.kind.as_str() {
        "email" => (None, String::new(), None, None),
        "discord_dm" => {
            if !crate::discord_roles::DiscordConfig::load(&state).await.can_write() {
                return Err(need("Messages on Discord aren't available right now."));
            }
            let linked: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM discord_links WHERE customer_id = $1)").bind(customer).fetch_one(&state.db).await?;
            if !linked {
                return Err(need("Link your Discord account first."));
            }
            (None, String::new(), None, None)
        }
        "discord" => {
            const WRONG: &str = "That isn't the address of a Discord webhook. It begins with https://discord.com/api/webhooks/.";
            let url = validate_discord_url(url.ok_or_else(|| need(WRONG))?).map_err(|_| need(WRONG))?.to_string();
            let hint = url_hint("discord", &url).rsplit(" · ").next().unwrap_or_default().replace("webhook ", "");
            (Some(url), hint, None, None)
        }
        "ntfy" => {
            const WRONG: &str = "That isn't the address of an ntfy topic. It looks like https://ntfy.sh/my-topic.";
            let (server, topic) = ntfy_topic(url.ok_or_else(|| need(WRONG))?).ok_or_else(|| need(WRONG))?;
            let host = server.trim_start_matches("https://");
            // Whoever knows the topic can read along.
            let hint = format!("{host}/{}…", topic.chars().take(3).collect::<String>());
            let token = new.token.as_deref().map(str::trim).filter(|t| !t.is_empty()).map(str::to_string);
            if token.as_ref().is_some_and(|t| t.len() > 200 || !t.bytes().all(|b| b.is_ascii_graphic())) {
                return Err(need("That isn't an access token of ntfy."));
            }
            (Some(format!("{server}/{topic}")), hint, token, None)
        }
        "webhook" => {
            let url = url.ok_or_else(|| need("Enter the address the messages should go to. It begins with https://."))?;
            crate::routes::admin::settings::validate_external_https_url(url)
                .map_err(|_| need("This address can't be used. It has to begin with https:// and be reachable from the internet."))?;
            let secret = format!("whsec_{}", generate_random_secret(32));
            (Some(url.to_string()), url_hint("webhook", url), Some(secret.clone()), Some(secret))
        }
        _ => return Err(need("Unknown kind of alert.")),
    };

    let key = state.config.encryption_key_bytes();
    let seal = |v: Option<String>| v.map(|v| encrypt_secret_string(&key, &v)).transpose().map_err(|e| ApiError::Internal(format!("alert: {e}")));
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM customer_alert_channels WHERE customer_id = $1").bind(customer).fetch_one(&state.db).await?;
    if count >= MOST {
        return Err(ApiError::BadRequest(format!("You can have up to {MOST} alerts.")));
    }
    let channel: Option<AlertChannel> = sqlx::query_as(&format!(
        "INSERT INTO customer_alert_channels (customer_id, kind, encrypted_url, hint, encrypted_secret, events, storage_percent, language)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING RETURNING {CHANNEL}"
    ))
    .bind(customer)
    .bind(&new.kind)
    .bind(seal(address)?)
    .bind(hint)
    .bind(seal(secret)?)
    .bind(&events)
    .bind(storage_percent)
    .bind(language)
    .fetch_optional(&state.db)
    .await?;
    let channel = channel.ok_or_else(|| ApiError::BadRequest("You already have this alert.".into()))?;
    by_customer(&state, &auth.0, "security", "alert_added", channel.id, format!("Added alerts by {} {}", channel.kind, channel.hint));
    Ok(Json(AddedAlertChannel { channel, secret: shown }))
}

/// Changes what a channel is told about, or pauses it.
#[utoipa::path(
    patch,
    path = "/{id}",
    tag = "Storefront Alerts",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Alert ID")),
    request_body = AlertChannelChange,
    responses((status = 200, body = AlertChannel), (status = 404, body = ErrorResponse))
)]
pub(crate) async fn change_alert(auth: AuthCustomer, State(state): State<AppState>, Path(id): Path<Uuid>, Json(new): Json<AlertChannelChange>) -> Result<Json<AlertChannel>, ApiError> {
    let kind: String = sqlx::query_scalar("SELECT kind FROM customer_alert_channels WHERE id = $1 AND customer_id = $2")
        .bind(id)
        .bind(auth.0.sub)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(gone)?;
    let events = new.events.map(|e| chosen(&kind, &e)).transpose()?;
    let storage_percent = new.storage_percent.map(percent).transpose()?;
    let language = new.language.as_deref().map(language).transpose()?;
    let channel: AlertChannel = sqlx::query_as(&format!(
        "UPDATE customer_alert_channels SET events = COALESCE($2, events), storage_percent = COALESCE($3, storage_percent),
                enabled = COALESCE($4, enabled), language = COALESCE($5, language)
         WHERE id = $1 RETURNING {CHANNEL}"
    ))
    .bind(id)
    .bind(events)
    .bind(storage_percent)
    .bind(new.enabled)
    .bind(language)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(gone)?;
    if new.enabled == Some(false) {
        sqlx::query("DELETE FROM customer_alerts WHERE channel_id = $1 AND state = 'pending'").bind(id).execute(&state.db).await?;
    }
    by_customer(&state, &auth.0, "security", "alert_changed", id, format!("Changed alerts by {} {}", channel.kind, channel.hint));
    Ok(Json(channel))
}

/// Ends the alerts over one channel.
#[utoipa::path(
    delete,
    path = "/{id}",
    tag = "Storefront Alerts",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Alert ID")),
    responses((status = 200, body = OkResponse), (status = 404, body = ErrorResponse))
)]
pub(crate) async fn delete_alert(auth: AuthCustomer, State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<Json<OkResponse>, ApiError> {
    let (kind, hint): (String, String) = sqlx::query_as("DELETE FROM customer_alert_channels WHERE id = $1 AND customer_id = $2 RETURNING kind, hint")
        .bind(id)
        .bind(auth.0.sub)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(gone)?;
    by_customer(&state, &auth.0, "security", "alert_removed", id, format!("Removed alerts by {kind} {hint}"));
    Ok(Json(OkResponse { ok: true }))
}

/// Sends a test message right away.
#[utoipa::path(
    post,
    path = "/{id}/test",
    tag = "Storefront Alerts",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Alert ID")),
    responses((status = 200, description = "Whether it arrived", body = AlertTest), (status = 400, description = "One was sent just now", body = ErrorResponse), (status = 404, body = ErrorResponse))
)]
pub(crate) async fn test_alert(auth: AuthCustomer, State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<Json<AlertTest>, ApiError> {
    let channel: Channel = sqlx::query_as("SELECT id, customer_id, kind, encrypted_url, encrypted_secret, language FROM customer_alert_channels WHERE id = $1 AND customer_id = $2")
        .bind(id)
        .bind(auth.0.sub)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(gone)?;
    // One per account and ten seconds, or this could flood somebody.
    let free = sqlx::query(
        "UPDATE customer_alert_channels SET tested_at = now() WHERE id = $1
           AND NOT EXISTS (SELECT 1 FROM customer_alert_channels WHERE customer_id = $2 AND tested_at > now() - interval '10 seconds')",
    )
    .bind(id)
    .bind(auth.0.sub)
    .execute(&state.db)
    .await?
    .rows_affected();
    if free == 0 {
        return Err(ApiError::BadRequest("A test message was sent just now. Wait ten seconds.".into()));
    }
    let sent = send(&state, &channel, &Message::test(&channel.language)).await;
    note(&state.db, id, &sent).await?;
    Ok(Json(AlertTest { sent: sent.is_ok(), problem: sent.err().map(|p| p.why.to_string()) }))
}
