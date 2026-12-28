//! Admin "Webhooks": outgoing notifications to Discord or any HTTPS endpoint.
//!
//! Reading needs `webhooks.view`, changing needs `webhooks.manage` (both implied by
//! `settings.manage`). URLs are secrets (a Discord webhook URL lets anyone post), so they
//! are stored encrypted and never returned; lists show a short hint instead.

use axum::extract::{Path, State};
use axum::Json;
use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::FromRow;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;
use vaultscope_common::crypto::encrypt_secret_string;
use vaultscope_db::webhooks::{is_known_event, EventDef, Severity, WebhookMessage, EVENTS};

use crate::auth::AuthAdmin;
use crate::error::ApiError;
use crate::maybe::Maybe;
use crate::openapi::ErrorResponse;
use crate::outbound_webhooks as out;
use crate::state::AppState;

const MAX_WEBHOOKS: i64 = 25;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_webhooks, create_webhook))
        .routes(routes!(list_events))
        .routes(routes!(update_webhook, delete_webhook))
        .routes(routes!(test_webhook))
        .routes(routes!(list_deliveries))
}

#[derive(Debug, Serialize, FromRow, ToSchema)]
pub struct WebhookView {
    pub id: Uuid,
    pub name: String,
    pub kind: String,
    pub url_hint: String,
    pub events: Vec<String>,
    pub enabled: bool,
    pub signed: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub last_delivery_at: Option<DateTime<Utc>>,
    pub last_status: Option<String>,
    pub last_error: Option<String>,
    pub sent_24h: i64,
    pub failed_24h: i64,
    pub pending: i64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct CreatedWebhook {
    #[serde(flatten)]
    pub webhook: WebhookView,
    /// Signing secret for `json` webhooks. Shown once; store it in the receiver.
    pub secret: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateWebhook {
    pub name: String,
    /// `discord` or `json`.
    pub kind: String,
    pub url: String,
    pub events: Vec<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateWebhook {
    pub name: Option<String>,
    /// Leave out (or empty) to keep the current URL.
    pub url: Option<String>,
    pub events: Option<Vec<String>>,
    pub enabled: Option<bool>,
}

#[derive(Debug, Deserialize, ToSchema, Default)]
pub struct TestRequest {
    /// Event to simulate; defaults to the webhook's first event.
    pub event: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TestResult {
    pub ok: bool,
    pub status: Option<i32>,
    pub error: Option<String>,
    pub event: String,
}

#[derive(Debug, Serialize, FromRow, ToSchema)]
pub struct DeliveryView {
    pub id: Uuid,
    pub event: String,
    pub status: String,
    pub attempts: i32,
    pub response_status: Option<i32>,
    pub error: Option<String>,
    pub is_test: bool,
    #[schema(value_type = Object)]
    pub payload: Value,
    pub created_at: DateTime<Utc>,
    pub delivered_at: Option<DateTime<Utc>>,
    pub next_attempt_at: DateTime<Utc>,
}

const VIEW_SELECT: &str = "SELECT w.id, w.name, w.kind, w.url_hint, w.events, w.enabled,
        (w.secret_encrypted IS NOT NULL) AS signed, w.created_at, w.updated_at,
        w.last_delivery_at, w.last_status, w.last_error,
        (SELECT count(*) FROM webhook_deliveries d WHERE d.webhook_id = w.id AND d.status = 'sent' AND d.created_at > now() - interval '24 hours') AS sent_24h,
        (SELECT count(*) FROM webhook_deliveries d WHERE d.webhook_id = w.id AND d.status = 'failed' AND d.created_at > now() - interval '24 hours') AS failed_24h,
        (SELECT count(*) FROM webhook_deliveries d WHERE d.webhook_id = w.id AND d.status IN ('pending', 'sending')) AS pending
    FROM webhooks w";

async fn load_view(state: &AppState, id: Uuid) -> Result<WebhookView, ApiError> {
    sqlx::query_as(&format!("{VIEW_SELECT} WHERE w.id = $1"))
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("Webhook not found".into()))
}

fn clean_name(raw: &str) -> Result<String, ApiError> {
    let name = raw.trim();
    if name.is_empty() || name.chars().count() > 80 {
        return Err(ApiError::BadRequest("Name must be 1 to 80 characters".into()));
    }
    Ok(name.to_string())
}

fn clean_events(raw: &[String]) -> Result<Vec<String>, ApiError> {
    let mut events: Vec<String> = Vec::new();
    for e in raw {
        let e = e.trim();
        if !is_known_event(e) {
            return Err(ApiError::BadRequest(format!("Unknown event '{e}'")));
        }
        if !events.iter().any(|x| x == e) {
            events.push(e.to_string());
        }
    }
    if events.is_empty() {
        return Err(ApiError::BadRequest("Select at least one event".into()));
    }
    // Keep catalog order so lists read the same everywhere.
    events.sort_by_key(|e| EVENTS.iter().position(|d| d.id == e));
    Ok(events)
}

async fn clean_url(kind: &str, raw: &str) -> Result<String, ApiError> {
    let url = raw.trim();
    match kind {
        "discord" => out::validate_discord_url(url).map(|u| u.to_string()).map_err(ApiError::BadRequest),
        "json" => {
            crate::routes::admin::settings::resolve_and_validate_external_https_url(url).await?;
            Ok(url.to_string())
        }
        _ => Err(ApiError::BadRequest("Type must be 'discord' or 'json'".into())),
    }
}

fn encrypt(state: &AppState, plain: &str) -> Result<String, ApiError> {
    encrypt_secret_string(&state.config.encryption_key_bytes(), plain)
        .map_err(|e| ApiError::Internal(format!("could not encrypt webhook secret: {e}")))
}

fn record(state: &AppState, auth: &AuthAdmin, action: &str, target: &str, detail: String) {
    crate::activity::spawn_record(
        state.db.clone(),
        Some(auth.0.sub),
        vaultscope_db::models::ActorType::Staff,
        auth.0.email.clone(),
        "webhooks".to_string(),
        action.to_string(),
        target.to_string(),
        detail,
    );
}

/// Example content for a test delivery, so the message looks like the real thing.
pub fn sample_message(event: &str) -> WebhookMessage {
    match event {
        "customer.registered" => WebhookMessage::new("New customer: Jane Doe", "jane@example.com signed up.")
            .field("Country", "DE")
            .link("/customers")
            .severity(Severity::Success),
        "order.created" => WebhookMessage::new("New order: SFTP - Standard", "Jane Doe ordered a service.")
            .field("Total", "€6.99 / month")
            .field("Payment", "Card")
            .link("/services")
            .severity(Severity::Success),
        "invoice.paid" => WebhookMessage::new("Invoice paid: VS-2026-0042", "€19.99 received from Jane Doe.")
            .field("Method", "Stripe")
            .link("/billing/invoices")
            .severity(Severity::Success),
        "service.provisioned" => WebhookMessage::new("Service ready: sftp-jane", "Provisioning finished.")
            .field("Product", "SFTP - Standard")
            .link("/services")
            .severity(Severity::Success),
        "service.provision_failed" => WebhookMessage::new("Provisioning failed: vps-test", "The provider rejected the request.")
            .field("Attempts", "3 of 3")
            .field("Error", "upstream provider error")
            .link("/jobs")
            .severity(Severity::Critical),
        "service.cancelled" => WebhookMessage::new("Service cancelled: sftp-jane", "Cancelled at period end.")
            .field("Reason", "Project finished")
            .link("/services")
            .severity(Severity::Warning),
        "ticket.created" => WebhookMessage::new("New ticket: Cannot connect via SFTP", "Priority high · Technical Support")
            .field("Customer", "Jane Doe")
            .link("/tickets")
            .severity(Severity::Warning),
        "ticket.customer_reply" => WebhookMessage::new("Reply on: Cannot connect via SFTP", "Jane Doe replied.")
            .link("/tickets"),
        "provider.sync_failed" => WebhookMessage::new("Hetzner Cloud sync failed", "The provider did not answer in time.")
            .link("/providers")
            .severity(Severity::Critical),
        "provider.price_changed" => WebhookMessage::new("Price change: CX22 (cx22) (Hetzner Cloud sync)", "1 change · 1 product affected · 1 now sell at or below cost")
            .field("Source", "Hetzner Cloud sync")
            .field("By", "automatic")
            .block(
                "Price changes",
                "diff",
                "- CX22 (cx22)                       provider       4.59\n+ CX22 (cx22)                       provider       7.10  (+54.7%)\n",
            )
            .block(
                "Affected products",
                "",
                "Product                                Price      Cost  Provider    Margin\nVPS S                                   6.99      4.59      7.10     -0.11  ! at/below cost\n",
            )
            .link("/providers")
            .severity(Severity::Warning),
        "product.price_changed" => WebhookMessage::new("2 product prices changed (Markup setting)", "2 changes · 2 products affected")
            .field("Source", "Markup setting")
            .field("By", "jane@vaultscope.de")
            .block(
                "Price changes",
                "diff",
                "- AMD Ryzen 9950X 256GB (NL)        price        633.14\n+ AMD Ryzen 9950X 256GB (NL)        price        651.20  (+2.9%)\n- AMD Epyc 4545P 128GB (NL)         price        316.04\n+ AMD Epyc 4545P 128GB (NL)         price        325.10  (+2.9%)\n",
            )
            .block(
                "Affected products",
                "",
                "Product                                Price      Cost    Margin\nAMD Epyc 4545P 128GB (NL)             325.10    249.00     76.10\nAMD Ryzen 9950X 256GB (NL)            651.20    499.00    152.20\n",
            )
            .link("/products"),
        "blog.published" => WebhookMessage::new("Introducing SFTP storage", "Fast, private file storage with flexible plans.")
            .field("Author", "Jane Doe")
            .field("Tags", "Product, Storage")
            .link("/blog")
            .public_link("https://vaultscope.de/blog")
            .image("https://vaultscope.de/seo/home.png"),
        "forum.thread_created" => WebhookMessage::new("How do I mount my storage on Debian 12?", "The connection works with FileZilla, but the drive should also be there after a restart.")
            .field("Author", "nightowl")
            .field("Category", "storage")
            .public_link("https://vaultscope.de/resources/forum"),
        "forum.reply_created" => WebhookMessage::new("Reply in: How do I mount my storage on Debian 12?", "Use sshfs with an entry in /etc/fstab and the option _netdev.")
            .field("Author", "rackrat")
            .field("Category", "storage")
            .public_link("https://vaultscope.de/resources/forum"),
        "forum.thread_solved" => WebhookMessage::new("Solved: How do I mount my storage on Debian 12?", "Use sshfs with an entry in /etc/fstab and the option _netdev.")
            .field("Author", "rackrat")
            .field("Category", "storage")
            .severity(Severity::Success)
            .public_link("https://vaultscope.de/resources/forum"),
        "forum.post_removed" => WebhookMessage::new("Forum post removed: Cheap game keys", "Buy cheap game keys at my shop.")
            .field("Author", "keyshop99")
            .field("Reason", "Advertising is not allowed in the forum.")
            .link("/forum")
            .severity(Severity::Warning),
        other => WebhookMessage::new(format!("Test event: {other}"), "This is a test from CAMOS."),
    }
}

#[utoipa::path(get, path = "/", tag = "Admin Webhooks", security(("bearer_auth" = [])),
    responses((status = 200, body = [WebhookView]), (status = 403, body = ErrorResponse)))]
pub(crate) async fn list_webhooks(auth: AuthAdmin, State(state): State<AppState>) -> Result<Json<Vec<WebhookView>>, ApiError> {
    crate::require_permission!(auth, state, "webhooks.view");
    let rows = sqlx::query_as(&format!("{VIEW_SELECT} ORDER BY w.created_at"))
        .fetch_all(&state.db)
        .await?;
    Ok(Json(rows))
}

#[utoipa::path(get, path = "/events", tag = "Admin Webhooks", security(("bearer_auth" = [])),
    responses((status = 200, body = [EventDef])))]
pub(crate) async fn list_events(auth: AuthAdmin, State(state): State<AppState>) -> Result<Json<Vec<EventDef>>, ApiError> {
    crate::require_permission!(auth, state, "webhooks.view");
    Ok(Json(EVENTS.to_vec()))
}

#[utoipa::path(post, path = "/", tag = "Admin Webhooks", security(("bearer_auth" = [])),
    request_body = CreateWebhook,
    responses((status = 200, body = CreatedWebhook), (status = 400, body = ErrorResponse)))]
pub(crate) async fn create_webhook(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Json(body): Json<CreateWebhook>,
) -> Result<Json<CreatedWebhook>, ApiError> {
    crate::require_permission!(auth, state, "webhooks.manage");
    let name = clean_name(&body.name)?;
    let kind = body.kind.trim().to_ascii_lowercase();
    let url = clean_url(&kind, &body.url).await?;
    let events = clean_events(&body.events)?;

    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM webhooks").fetch_one(&state.db).await?;
    if count >= MAX_WEBHOOKS {
        return Err(ApiError::BadRequest(format!("At most {MAX_WEBHOOKS} webhooks")));
    }

    let secret = (kind == "json").then(|| {
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        format!("whsec_{}", hex::encode(bytes))
    });
    let secret_encrypted = secret.as_deref().map(|s| encrypt(&state, s)).transpose()?;

    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO webhooks (name, kind, url_encrypted, url_hint, secret_encrypted, events, enabled, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id",
    )
    .bind(&name)
    .bind(&kind)
    .bind(encrypt(&state, &url)?)
    .bind(out::url_hint(&kind, &url))
    .bind(secret_encrypted)
    .bind(&events)
    .bind(body.enabled)
    .bind(auth.0.sub)
    .fetch_one(&state.db)
    .await?;

    record(&state, &auth, "webhook_created", &id.to_string(), format!("Created {kind} webhook '{name}' for {}", events.join(", ")));
    Ok(Json(CreatedWebhook { webhook: load_view(&state, id).await?, secret }))
}

#[utoipa::path(put, path = "/{id}", tag = "Admin Webhooks", security(("bearer_auth" = [])),
    params(("id" = Uuid, Path)), request_body = UpdateWebhook,
    responses((status = 200, body = WebhookView), (status = 404, body = ErrorResponse)))]
pub(crate) async fn update_webhook(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateWebhook>,
) -> Result<Json<WebhookView>, ApiError> {
    crate::require_permission!(auth, state, "webhooks.manage");
    let kind: String = sqlx::query_scalar("SELECT kind FROM webhooks WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("Webhook not found".into()))?;

    let name = body.name.as_deref().map(clean_name).transpose()?;
    let events = body.events.as_deref().map(clean_events).transpose()?;
    let url = match body.url.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
        Some(u) => Some(clean_url(&kind, u).await?),
        None => None,
    };
    let (url_encrypted, url_hint) = match &url {
        Some(u) => (Some(encrypt(&state, u)?), Some(out::url_hint(&kind, u))),
        None => (None, None),
    };

    sqlx::query(
        "UPDATE webhooks SET
            name = COALESCE($2, name),
            events = COALESCE($3, events),
            enabled = COALESCE($4, enabled),
            url_encrypted = COALESCE($5, url_encrypted),
            url_hint = COALESCE($6, url_hint),
            updated_at = now()
         WHERE id = $1",
    )
    .bind(id)
    .bind(&name)
    .bind(&events)
    .bind(body.enabled)
    .bind(url_encrypted)
    .bind(url_hint)
    .execute(&state.db)
    .await?;

    let mut changes = Vec::new();
    if name.is_some() { changes.push("name"); }
    if events.is_some() { changes.push("events"); }
    if body.enabled.is_some() { changes.push(if body.enabled == Some(true) { "enabled" } else { "disabled" }); }
    if url.is_some() { changes.push("URL"); }
    record(&state, &auth, "webhook_updated", &id.to_string(), format!("Updated webhook: {}", changes.join(", ")));
    Ok(Json(load_view(&state, id).await?))
}

#[utoipa::path(delete, path = "/{id}", tag = "Admin Webhooks", security(("bearer_auth" = [])),
    params(("id" = Uuid, Path)), responses((status = 200), (status = 404, body = ErrorResponse)))]
pub(crate) async fn delete_webhook(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    crate::require_permission!(auth, state, "webhooks.manage");
    let name: Option<String> = sqlx::query_scalar("DELETE FROM webhooks WHERE id = $1 RETURNING name")
        .bind(id)
        .fetch_optional(&state.db)
        .await?;
    let name = name.ok_or_else(|| ApiError::NotFound("Webhook not found".into()))?;
    record(&state, &auth, "webhook_deleted", &id.to_string(), format!("Deleted webhook '{name}'"));
    Ok(Json(serde_json::json!({ "deleted": true })))
}

#[utoipa::path(post, path = "/{id}/test", tag = "Admin Webhooks", security(("bearer_auth" = [])),
    params(("id" = Uuid, Path)), request_body = TestRequest,
    responses((status = 200, body = TestResult), (status = 404, body = ErrorResponse)))]
pub(crate) async fn test_webhook(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Maybe(body): Maybe<TestRequest>,
) -> Result<Json<TestResult>, ApiError> {
    crate::require_permission!(auth, state, "webhooks.manage");
    let row: Option<(String, String, Option<String>, Vec<String>)> =
        sqlx::query_as("SELECT kind, url_encrypted, secret_encrypted, events FROM webhooks WHERE id = $1")
            .bind(id)
            .fetch_optional(&state.db)
            .await?;
    let (kind, url_encrypted, secret_encrypted, events) = row.ok_or_else(|| ApiError::NotFound("Webhook not found".into()))?;

    let event = match body.and_then(|b| b.event) {
        Some(e) if is_known_event(e.trim()) => e.trim().to_string(),
        Some(e) => return Err(ApiError::BadRequest(format!("Unknown event '{e}'"))),
        None => events.first().cloned().unwrap_or_else(|| EVENTS[0].id.to_string()),
    };

    // One test per 5 seconds per webhook keeps a stuck button from spamming the channel.
    let recent: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM webhook_deliveries WHERE webhook_id = $1 AND is_test AND created_at > now() - interval '5 seconds')",
    )
    .bind(id)
    .fetch_one(&state.db)
    .await?;
    if recent {
        return Err(ApiError::BadRequest("Wait a few seconds between tests".into()));
    }

    let msg = sample_message(&event);
    let delivery_id = Uuid::now_v7();
    let outcome = match out::load_target(&state.config.encryption_key_bytes(), &kind, &url_encrypted, secret_encrypted.as_deref()) {
        Ok(target) => out::deliver(&target, &event, &msg, delivery_id, true).await,
        Err(e) => out::Outcome { ok: false, status: None, error: Some(e), retry_after: None },
    };

    sqlx::query(
        "INSERT INTO webhook_deliveries (id, webhook_id, event, payload, status, attempts, response_status, error, is_test, delivered_at)
         VALUES ($1, $2, $3, $4, $5, 1, $6, $7, true, CASE WHEN $8 THEN now() END)",
    )
    .bind(delivery_id)
    .bind(id)
    .bind(&event)
    .bind(serde_json::to_value(&msg).unwrap_or_default())
    .bind(if outcome.ok { "sent" } else { "failed" })
    .bind(outcome.status)
    .bind(&outcome.error)
    .bind(outcome.ok)
    .execute(&state.db)
    .await?;
    sqlx::query("UPDATE webhooks SET last_delivery_at = now(), last_status = $2, last_error = $3 WHERE id = $1")
        .bind(id)
        .bind(if outcome.ok { "ok" } else { "error" })
        .bind(&outcome.error)
        .execute(&state.db)
        .await?;

    Ok(Json(TestResult { ok: outcome.ok, status: outcome.status, error: outcome.error, event }))
}

#[utoipa::path(get, path = "/{id}/deliveries", tag = "Admin Webhooks", security(("bearer_auth" = [])),
    params(("id" = Uuid, Path)), responses((status = 200, body = [DeliveryView])))]
pub(crate) async fn list_deliveries(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<DeliveryView>>, ApiError> {
    crate::require_permission!(auth, state, "webhooks.view");
    let rows = sqlx::query_as(
        "SELECT id, event, status, attempts, response_status, error, is_test, payload, created_at, delivered_at, next_attempt_at
         FROM webhook_deliveries WHERE webhook_id = $1 ORDER BY created_at DESC LIMIT 30",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(rows))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_event_has_a_specific_sample() {
        for e in EVENTS {
            assert!(!sample_message(e.id).title.starts_with("Test event"), "{}", e.id);
        }
    }

    #[test]
    fn events_are_validated_deduped_and_ordered() {
        let ev = clean_events(&["ticket.created".into(), "order.created".into(), "ticket.created".into()]).unwrap();
        assert_eq!(ev, vec!["order.created", "ticket.created"]);
        assert!(clean_events(&[]).is_err());
        assert!(clean_events(&["nope".into()]).is_err());
    }
}
