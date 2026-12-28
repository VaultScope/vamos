//! Delivery of outgoing webhooks (see `vaultscope_db::webhooks` for events and queueing).
//!
//! * `discord` webhooks get a Components V2 message: a coloured container with the title,
//!   summary, fields and time, plus an "Open in CAMOS" link button. Mentions are disabled.
//! * `json` webhooks get a signed JSON body (`X-VaultScope-Signature: sha256=<hex>` over
//!   `"<timestamp>.<body>"`, HMAC-SHA256 with the webhook's secret).
//!
//! The worker claims due deliveries with `FOR UPDATE SKIP LOCKED`, so several API instances
//! can run it. Failures are retried with exponential backoff (5 attempts in total).

use std::time::Duration;

use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::Sha256;
use uuid::Uuid;
use vaultscope_common::crypto::{decrypt_secret_string, ENCRYPTED_SECRET_PREFIX};
use vaultscope_db::webhooks::{safe_https_url, Severity, WebhookMessage, EVENTS};

use crate::state::AppState;

pub const MAX_ATTEMPTS: i32 = 5;
const BATCH: i64 = 20;
const POLL: Duration = Duration::from_secs(3);

/// Discord flag that switches a message to Components V2 (no `content`/`embeds`).
const IS_COMPONENTS_V2: u64 = 1 << 15;

/// Hosts that serve Discord webhooks. Anything else is refused for `discord` webhooks.
pub const DISCORD_HOSTS: &[&str] = &["discord.com", "discordapp.com", "canary.discord.com", "ptb.discord.com"];

pub fn admin_base_url() -> String {
    std::env::var("CAMOS_URL")
        .ok()
        .map(|u| u.trim().trim_end_matches('/').to_string())
        .filter(|u| u.starts_with("https://"))
        .unwrap_or_else(|| "https://camos.vaultscope.de".to_string())
}

/// Accepts only `https://<discord host>/api/webhooks/<id>/<token>` (optionally with `?thread_id=`).
pub fn validate_discord_url(raw: &str) -> Result<reqwest::Url, String> {
    let url = reqwest::Url::parse(raw.trim()).map_err(|_| "Not a valid URL".to_string())?;
    let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
    let segments: Vec<&str> = url.path_segments().map(|s| s.filter(|p| !p.is_empty()).collect()).unwrap_or_default();
    let shape_ok = matches!(segments.as_slice(), ["api", "webhooks", id, token] | ["api", "v10", "webhooks", id, token]
        if id.chars().all(|c| c.is_ascii_digit()) && !token.is_empty() && token.len() <= 200);
    if url.scheme() != "https" || !DISCORD_HOSTS.contains(&host.as_str()) || url.port().is_some() || !shape_ok {
        return Err("Use the webhook URL Discord shows under Channel settings > Integrations > Webhooks (https://discord.com/api/webhooks/…)".into());
    }
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err("The URL must not contain credentials or a fragment".into());
    }
    if url.query_pairs().any(|(k, _)| k != "thread_id") {
        return Err("Only the thread_id query parameter is allowed".into());
    }
    Ok(url)
}

/// Short, non-secret label for a URL ("discord.com/api/webhooks/1234…" / "hooks.example.com/…").
pub fn url_hint(kind: &str, url: &str) -> String {
    let Ok(u) = reqwest::Url::parse(url) else { return "invalid URL".into() };
    let host = u.host_str().unwrap_or_default();
    if kind == "discord" {
        let id = u.path_segments().and_then(|mut s| s.find(|p| p.chars().all(|c| c.is_ascii_digit()) && p.len() > 4));
        return match id {
            Some(id) => format!("{host} · webhook …{}", &id[id.len().saturating_sub(4)..]),
            None => host.to_string(),
        };
    }
    let path = u.path();
    if path.len() > 1 { format!("{host}/…") } else { host.to_string() }
}

/// Backslash-escapes Discord markdown so customer-provided text renders literally, and breaks
/// `scheme://` so a URL in, say, a ticket subject is not turned into a clickable link.
pub fn escape_markdown(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '\\' | '*' | '_' | '~' | '`' | '|' | '>' | '#' | '[' | ']' | '(' | ')' | '-' | '@' | '<') {
            out.push('\\');
        }
        out.push(c);
    }
    out.replace("://", ":\u{200B}//")
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut t: String = s.chars().take(max.saturating_sub(1)).collect();
    t.push('…');
    t
}

fn accent(severity: Severity) -> u32 {
    match severity {
        Severity::Info => 0x5B3FD9,
        Severity::Success => 0x16A34A,
        Severity::Warning => 0xD97706,
        Severity::Critical => 0xDC2626,
    }
}

fn event_label(event: &str) -> &str {
    EVENTS.iter().find(|e| e.id == event).map(|e| e.label).unwrap_or(event)
}

/// Builds the Components V2 body for Discord's Execute Webhook endpoint.
pub fn discord_payload(event: &str, msg: &WebhookMessage, at: DateTime<Utc>, admin_base: &str, test: bool) -> Value {
    let mut inner = vec![json!({
        "type": 10,
        "content": format!("### {}{}", if test { "[Test] " } else { "" }, escape_markdown(&truncate(&msg.title, 200)))
    })];
    if !msg.summary.trim().is_empty() {
        inner.push(json!({ "type": 10, "content": escape_markdown(&truncate(&msg.summary, 1200)) }));
    }
    if let Some(image) = msg.image_url.as_deref().and_then(safe_https_url) {
        inner.push(json!({ "type": 12, "items": [{ "media": { "url": image } }] }));
    }
    if !msg.fields.is_empty() {
        let lines: Vec<String> = msg
            .fields
            .iter()
            .take(12)
            .map(|(k, v)| format!("**{}**\n{}", escape_markdown(&truncate(k, 60)), escape_markdown(&truncate(v, 300))))
            .collect();
        inner.push(json!({ "type": 14, "divider": true, "spacing": 1 }));
        inner.push(json!({ "type": 10, "content": lines.join("\n") }));
    }
    for b in msg.blocks.iter().take(4) {
        inner.push(json!({ "type": 14, "divider": true, "spacing": 1 }));
        inner.push(json!({ "type": 10, "content": code_block_markdown(b) }));
    }
    inner.push(json!({
        "type": 10,
        "content": format!("-# {} · `{}` · <t:{}:f>", escape_markdown(event_label(event)), event, at.timestamp())
    }));

    let mut components = vec![json!({ "type": 17, "accent_color": accent(msg.severity), "components": inner })];
    let mut buttons = Vec::new();
    if let Some(url) = msg.public_url.as_deref().and_then(safe_https_url) {
        buttons.push(json!({ "type": 2, "style": 5, "label": "Read post", "url": url }));
    }
    if let Some(path) = msg.admin_path.as_deref().filter(|p| p.starts_with('/') && !p.starts_with("//")) {
        buttons.push(json!({ "type": 2, "style": 5, "label": "Open in CAMOS", "url": format!("{admin_base}{path}") }));
    }
    if !buttons.is_empty() {
        components.push(json!({ "type": 1, "components": buttons }));
    }
    json!({
        "username": "VaultScope",
        "flags": IS_COMPONENTS_V2,
        "allowed_mentions": { "parse": [] },
        "components": components,
    })
}

/// Discord markdown for one block: bold title, then a fenced code block. Backticks in the body
/// are replaced so nothing can close the fence early; long bodies are cut at a line boundary.
fn code_block_markdown(b: &vaultscope_db::webhooks::CodeBlock) -> String {
    const MAX_BODY: usize = 1400;
    let lang: String = b.lang.chars().filter(|c| c.is_ascii_alphanumeric()).take(12).collect();
    let clean = b.body.replace('`', "'");
    let mut body = String::new();
    let lines: Vec<&str> = clean.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        let line: String = line.chars().take(120).collect();
        if body.len() + line.len() + 1 > MAX_BODY {
            body.push_str(&format!("... {} more lines\n", lines.len() - i));
            break;
        }
        body.push_str(&line);
        body.push('\n');
    }
    let title = escape_markdown(&truncate(&b.title, 80));
    format!("**{title}**\n```{lang}\n{body}```")
}

pub fn json_payload(event: &str, msg: &WebhookMessage, at: DateTime<Utc>, delivery_id: Uuid, admin_base: &str, test: bool) -> Value {
    json!({
        "id": delivery_id,
        "event": event,
        "test": test,
        "occurred_at": at,
        "title": msg.title,
        "summary": msg.summary,
        "severity": msg.severity,
        "fields": msg.fields.iter().map(|(k, v)| json!({ "name": k, "value": v })).collect::<Vec<_>>(),
        "url": msg.admin_path.as_deref().filter(|p| p.starts_with('/')).map(|p| format!("{admin_base}{p}")),
        "public_url": msg.public_url.as_deref().and_then(safe_https_url),
        "image_url": msg.image_url.as_deref().and_then(safe_https_url),
        "blocks": msg.blocks,
        "details": msg.details,
    })
}

pub fn sign(secret: &str, timestamp: i64, body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key length");
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

pub struct Target {
    pub kind: String,
    pub url: String,
    pub secret: Option<String>,
}

pub struct Outcome {
    pub ok: bool,
    pub status: Option<i32>,
    pub error: Option<String>,
    /// Seconds Discord asked us to wait (HTTP 429).
    pub retry_after: Option<f64>,
}

fn decrypt(key: &[u8; 32], stored: &str) -> Result<String, String> {
    if !stored.starts_with(ENCRYPTED_SECRET_PREFIX) {
        return Err("stored value is not encrypted".into());
    }
    decrypt_secret_string(key, stored).map_err(|_| "could not decrypt (was ENCRYPTION_KEY changed?)".into())
}

pub fn load_target(key: &[u8; 32], kind: &str, url_encrypted: &str, secret_encrypted: Option<&str>) -> Result<Target, String> {
    Ok(Target {
        kind: kind.to_string(),
        url: decrypt(key, url_encrypted)?,
        secret: secret_encrypted.map(|s| decrypt(key, s)).transpose()?,
    })
}

pub(crate) fn client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .connect_timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        // A proxy would look the name up again, and might get another address than the one checked.
        .no_proxy()
        .user_agent("VaultScope-Webhooks/1.0")
}

fn http() -> reqwest::Client {
    client_builder().build().unwrap_or_default()
}

/// Largest error body read from a receiver; the rest is ignored.
const MAX_ERROR_BODY: usize = 16 * 1024;

async fn read_capped(mut resp: reqwest::Response) -> String {
    let mut buf = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        let room = MAX_ERROR_BODY.saturating_sub(buf.len());
        buf.extend_from_slice(&chunk[..chunk.len().min(room)]);
        if buf.len() >= MAX_ERROR_BODY {
            break;
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// Sends one message to one target. Never panics; every problem becomes an `Outcome` error.
pub async fn deliver(target: &Target, event: &str, msg: &WebhookMessage, delivery_id: Uuid, test: bool) -> Outcome {
    let at = Utc::now();
    let base = admin_base_url();
    let fail = |e: String| Outcome { ok: false, status: None, error: Some(e), retry_after: None };

    let request = match target.kind.as_str() {
        "discord" => {
            let mut url = match validate_discord_url(&target.url) {
                Ok(u) => u,
                Err(e) => return fail(e),
            };
            url.query_pairs_mut().append_pair("wait", "true").append_pair("with_components", "true");
            http().post(url).json(&discord_payload(event, msg, at, &base, test))
        }
        "json" => {
            // Resolve once, refuse private/loopback/link-local addresses, then connect only to
            // the vetted addresses so DNS rebinding cannot redirect the request inside.
            let (host, addrs) = match crate::routes::admin::settings::resolve_pinned_external_https_url(&target.url).await {
                Ok(v) => v,
                Err(_) => return fail("URL must be public HTTPS (private, loopback and internal addresses are refused)".into()),
            };
            let client = match client_builder().resolve_to_addrs(&host, &addrs).build() {
                Ok(c) => c,
                Err(_) => return fail("could not prepare the request".into()),
            };
            let body = serde_json::to_vec(&json_payload(event, msg, at, delivery_id, &base, test)).unwrap_or_default();
            let ts = at.timestamp();
            let mut req = client
                .post(&target.url)
                .header("Content-Type", "application/json")
                .header("X-VaultScope-Event", event)
                .header("X-VaultScope-Delivery", delivery_id.to_string())
                .header("X-VaultScope-Timestamp", ts.to_string());
            if let Some(secret) = &target.secret {
                req = req.header("X-VaultScope-Signature", sign(secret, ts, &body));
            }
            req.body(body)
        }
        other => return fail(format!("unknown webhook kind {other}")),
    };

    match request.send().await {
        Ok(resp) => {
            let status = resp.status();
            let retry_after = if status.as_u16() == 429 {
                resp.headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.parse::<f64>().ok())
            } else {
                None
            };
            if status.is_success() {
                Outcome { ok: true, status: Some(status.as_u16() as i32), error: None, retry_after: None }
            } else {
                let text = read_capped(resp).await;
                // Discord explains rejected payloads in a JSON `message`; keep it short and token-free.
                let detail = serde_json::from_str::<Value>(&text)
                    .ok()
                    .and_then(|v| v.get("message").and_then(Value::as_str).map(str::to_string))
                    .unwrap_or_default();
                Outcome {
                    ok: false,
                    status: Some(status.as_u16() as i32),
                    error: Some(truncate(format!("HTTP {status} {detail}").trim(), 300)),
                    retry_after,
                }
            }
        }
        Err(e) => {
            let reason = if e.is_timeout() {
                "timed out".to_string()
            } else if e.is_connect() {
                "could not connect".to_string()
            } else {
                "request failed".to_string()
            };
            fail(reason)
        }
    }
}

/// Seconds until the next attempt after `attempts` failures (30s, 1m, 2m, 4m…).
pub fn backoff_secs(attempts: i32, retry_after: Option<f64>) -> f64 {
    let exp = 30.0 * 2f64.powi((attempts - 1).clamp(0, 10));
    retry_after.map(|r| r.max(1.0)).unwrap_or(exp).min(3600.0)
}

#[derive(sqlx::FromRow)]
struct Due {
    id: Uuid,
    event: String,
    payload: Value,
    attempts: i32,
    is_test: bool,
    kind: Option<String>,
    url_encrypted: Option<String>,
    secret_encrypted: Option<String>,
    enabled: Option<bool>,
    webhook_id: Uuid,
}

async fn finish(state: &AppState, d: &Due, outcome: &Outcome) {
    let terminal = outcome.ok || d.attempts >= MAX_ATTEMPTS;
    let status = if outcome.ok { "sent" } else if terminal { "failed" } else { "pending" };
    let delay = backoff_secs(d.attempts, outcome.retry_after);
    let _ = sqlx::query(
        "UPDATE webhook_deliveries SET status = $2, response_status = $3, error = $4,
             delivered_at = CASE WHEN $5 THEN now() ELSE delivered_at END,
             next_attempt_at = now() + make_interval(secs => $6)
         WHERE id = $1",
    )
    .bind(d.id)
    .bind(status)
    .bind(outcome.status)
    .bind(&outcome.error)
    .bind(outcome.ok)
    .bind(delay)
    .execute(&state.db)
    .await;
    let _ = sqlx::query(
        "UPDATE webhooks SET last_delivery_at = now(), last_status = $2, last_error = $3 WHERE id = $1",
    )
    .bind(d.webhook_id)
    .bind(if outcome.ok { "ok" } else { "error" })
    .bind(&outcome.error)
    .execute(&state.db)
    .await;
}

async fn process_batch(state: &AppState) -> usize {
    // Deliveries stuck in 'sending' (instance crashed mid-request) become due again. The wait is
    // longer than a full batch can take (20 × 10 s timeout), so a slow batch on another
    // instance is never sent twice.
    let _ = sqlx::query(
        "UPDATE webhook_deliveries SET status = 'pending'
         WHERE status = 'sending' AND next_attempt_at < now() - interval '10 minutes'",
    )
    .execute(&state.db)
    .await;

    let due: Vec<Due> = match sqlx::query_as(
        "WITH claimed AS (
             UPDATE webhook_deliveries d SET status = 'sending', attempts = attempts + 1, next_attempt_at = now()
             WHERE d.id IN (
                 SELECT id FROM webhook_deliveries
                 WHERE status = 'pending' AND next_attempt_at <= now()
                 ORDER BY next_attempt_at
                 LIMIT $1
                 FOR UPDATE SKIP LOCKED)
             RETURNING d.id, d.webhook_id, d.event, d.payload, d.attempts, d.is_test)
         SELECT c.id, c.webhook_id, c.event, c.payload, c.attempts, c.is_test,
                w.kind, w.url_encrypted, w.secret_encrypted, w.enabled
         FROM claimed c LEFT JOIN webhooks w ON w.id = c.webhook_id",
    )
    .bind(BATCH)
    .fetch_all(&state.db)
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!(error = %e, "webhook worker could not claim deliveries");
            return 0;
        }
    };

    let key = state.config.encryption_key_bytes();
    let count = due.len();
    for mut d in due {
        let outcome = match (&d.kind, &d.url_encrypted, d.enabled) {
            (Some(kind), Some(url), Some(true)) => match load_target(&key, kind, url, d.secret_encrypted.as_deref()) {
                Ok(target) => {
                    let msg: WebhookMessage = serde_json::from_value(d.payload.clone()).unwrap_or_default();
                    deliver(&target, &d.event, &msg, d.id, d.is_test).await
                }
                Err(e) => Outcome { ok: false, status: None, error: Some(e), retry_after: None },
            },
            _ => {
                // Disabled or deleted while queued: give up right away.
                d.attempts = MAX_ATTEMPTS;
                Outcome { ok: false, status: None, error: Some("webhook disabled".into()), retry_after: None }
            }
        };
        finish(state, &d, &outcome).await;
    }
    count
}

/// Background loop: delivers due webhooks every few seconds and prunes old history daily.
pub async fn run_worker(state: AppState, mut shutdown: tokio::sync::watch::Receiver<bool>) {
    let mut last_prune: Option<DateTime<Utc>> = None;
    loop {
        let handled = process_batch(&state).await;
        if last_prune.is_none_or(|t| Utc::now() - t > chrono::Duration::hours(24)) {
            let _ = sqlx::query("DELETE FROM webhook_deliveries WHERE created_at < now() - interval '30 days' AND status IN ('sent', 'failed')")
                .execute(&state.db)
                .await;
            last_prune = Some(Utc::now());
        }
        let wait = if handled as i64 == BATCH { Duration::from_millis(200) } else { POLL };
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = shutdown.changed() => return,
        }
    }
}

/// Queues `invoice.paid` inside the caller's transaction, isolated in a savepoint so a
/// webhook problem can never roll back the payment itself.
pub async fn queue_invoice_paid(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>, invoice_id: Uuid, via: &str) {
    use sqlx::Acquire;
    let Ok(mut sp) = tx.begin().await else { return };
    let row: Option<(String, rust_decimal::Decimal, String, Uuid)> = sqlx::query_as(
        "SELECT i.invoice_number, i.total, COALESCE(NULLIF(c.name, ''), c.email, ''), i.customer_id
         FROM invoices i LEFT JOIN customers c ON c.id = i.customer_id WHERE i.id = $1",
    )
    .bind(invoice_id)
    .fetch_optional(&mut *sp)
    .await
    .ok()
    .flatten();
    let Some((number, total, customer, customer_id)) = row else { return };
    let msg = WebhookMessage::new(
        format!("Invoice paid: {number}"),
        format!("€{} received from {customer}.", total.round_dp(2)),
    )
    .field("Method", via)
    .link(format!("/customers/{customer_id}"))
    .severity(Severity::Success);
    match vaultscope_db::webhooks::enqueue(&mut *sp, "invoice.paid", &msg).await {
        Ok(_) => {
            let _ = sp.commit().await;
        }
        Err(e) => tracing::warn!(error = %e, "failed to queue invoice.paid webhook"),
    }
}


/// Public URL of a blog post, with the slug safely encoded.
fn blog_post_url(storefront_base: &str, slug: &str) -> Option<String> {
    let mut url = reqwest::Url::parse(storefront_base).ok()?;
    url.path_segments_mut().ok()?.pop_if_empty().push("blog").push(slug);
    Some(url.to_string())
}

/// Blog images are stored either as absolute URLs or as paths on the website (`/uploads/…`).
fn blog_image_url(storefront_base: &str, image: &str) -> Option<String> {
    let image = image.trim();
    if image.starts_with("https://") {
        return Some(image.to_string());
    }
    if image.starts_with('/') && !image.starts_with("//") {
        return reqwest::Url::parse(storefront_base).ok()?.join(image).ok().map(|u| u.to_string());
    }
    None
}

/// Announces a blog post via `blog.published`, at most once per post: the post is marked as
/// announced in the same transaction that queues the deliveries, so concurrent saves, edits of
/// a live post and unpublish/republish never send it twice.
pub async fn queue_blog_published(pool: &sqlx::PgPool, storefront_base: &str, post_id: Uuid) {
    /// title, slug, excerpt, image_url, tags, author name
    type Announced = (String, String, String, Option<String>, Vec<String>, Option<String>);
    let Ok(mut tx) = pool.begin().await else { return };
    let row: Result<Option<Announced>, _> = sqlx::query_as(
        "UPDATE blog_posts b SET webhook_announced_at = now()
         WHERE b.id = $1 AND b.status = 'published' AND b.webhook_announced_at IS NULL
         RETURNING b.title, b.slug, b.excerpt, b.image_url, b.tags,
                   (SELECT COALESCE(NULLIF(trim(concat_ws(' ', s.first_name, s.last_name)), ''), s.username)
                    FROM staff s WHERE s.id = b.author_id)",
    )
    .bind(post_id)
    .fetch_optional(&mut *tx)
    .await;
    let (title, slug, excerpt, image, tags, author) = match row {
        Ok(Some(r)) => r,
        Ok(None) => return,
        Err(e) => {
            tracing::warn!(error = %e, "failed to mark blog post as announced");
            return;
        }
    };

    let mut msg = WebhookMessage::new(title, excerpt)
        .field("Author", author.unwrap_or_default())
        .field("Tags", tags.join(", "))
        .link(format!("/blog/{post_id}"))
        .severity(Severity::Info);
    if let Some(url) = blog_post_url(storefront_base, &slug) {
        msg = msg.public_link(&url);
    }
    if let Some(url) = image.as_deref().and_then(|i| blog_image_url(storefront_base, i)) {
        msg = msg.image(&url);
    }

    match vaultscope_db::webhooks::enqueue(&mut *tx, "blog.published", &msg).await {
        Ok(_) => {
            let _ = tx.commit().await;
        }
        Err(e) => tracing::warn!(error = %e, "failed to queue blog.published webhook"),
    }
}

/// `queue_blog_published` from a request handler, without delaying the response.
pub fn emit_blog_published(state: &AppState, post_id: Uuid) {
    let pool = state.db.clone();
    let base = state.config.storefront_url.trim().trim_end_matches('/').to_string();
    tokio::spawn(async move { queue_blog_published(&pool, &base, post_id).await });
}

/// Queues an event from a request handler without delaying the response.
pub fn emit(state: &AppState, event: &'static str, message: WebhookMessage) {
    let pool = state.db.clone();
    tokio::spawn(async move { vaultscope_db::webhooks::enqueue_logged(&pool, event, message).await });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn customer_urls_are_not_linkified() {
        let e = escape_markdown("pay at https://evil.example/login");
        assert!(!e.contains("https://"));
        assert!(e.contains("https:\u{200B}//evil.example/login"));
    }

    #[test]
    fn discord_urls_are_strictly_checked() {
        assert!(validate_discord_url("https://discord.com/api/webhooks/123456789/abcDEF-_x").is_ok());
        assert!(validate_discord_url("https://discord.com/api/webhooks/123/tok?thread_id=9").is_ok());
        for bad in [
            "http://discord.com/api/webhooks/1/t",
            "https://discord.com.evil.io/api/webhooks/1/t",
            "https://evil.io/api/webhooks/1/t",
            "https://discord.com/api/webhooks/abc/t",
            "https://discord.com/api/webhooks/1",
            "https://discord.com:8443/api/webhooks/1/t",
            "https://u:p@discord.com/api/webhooks/1/t",
            "https://discord.com/api/webhooks/1/t?wait=false",
        ] {
            assert!(validate_discord_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn discord_payload_renders_diff_and_product_blocks_safely() {
        let msg = WebhookMessage::new("Prices changed", "2 products")
            .block("Price changes", "diff", "- CX22 ```@everyone   4.59\n+ CX22   4.99")
            .block("Affected products", "", "CX22 VPS   6.99   4.99")
            .details(json!({ "changes": 2 }));
        let v = discord_payload("product.price_changed", &msg, Utc::now(), "https://camos.example", false);
        let texts: Vec<String> = v["components"][0]["components"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|c| c["content"].as_str().map(String::from))
            .collect();
        let diff = texts.iter().find(|t| t.starts_with("**Price changes**")).unwrap();
        assert!(diff.contains("```diff\n- CX22 '''@everyone"));
        assert_eq!(diff.matches("```").count(), 2, "only our own fence");
        assert!(texts.iter().any(|t| t.starts_with("**Affected products**\n```\nCX22 VPS")));
        let j = json_payload("product.price_changed", &msg, Utc::now(), Uuid::nil(), "https://camos.example", false);
        assert_eq!(j["blocks"][0]["lang"], "diff");
        assert_eq!(j["details"]["changes"], 2);
        // Very long blocks are cut at a line boundary.
        let long = (0..400).map(|i| format!("+ product {i}   1.00")).collect::<Vec<_>>().join("\n");
        let v = discord_payload("product.price_changed", &WebhookMessage::new("t", "s").block("Price changes", "diff", long), Utc::now(), "https://camos.example", false);
        let t = v["components"][0]["components"][3]["content"].as_str().unwrap();
        assert!(t.len() < 1600 && t.contains("more lines") && t.ends_with("```"));
    }

    #[test]
    fn discord_payload_uses_components_v2_without_mentions() {
        let msg = WebhookMessage::new("New ticket: *help* @everyone", "Server down")
            .field("Customer", "Jane <@123>")
            .link("/tickets/abc")
            .severity(Severity::Warning);
        let at = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        let v = discord_payload("ticket.created", &msg, at, "https://camos.example", false);
        assert_eq!(v["flags"], 1 << 15);
        assert_eq!(v["allowed_mentions"]["parse"], json!([]));
        assert!(v.get("content").is_none() && v.get("embeds").is_none());
        let container = &v["components"][0];
        assert_eq!(container["type"], 17);
        assert_eq!(container["accent_color"], 0xD97706);
        let title = container["components"][0]["content"].as_str().unwrap();
        assert!(title.starts_with("### ") && title.contains("\\*help\\*") && title.contains("\\@everyone"));
        let fields = container["components"][3]["content"].as_str().unwrap();
        assert!(fields.contains("**Customer**") && fields.contains("\\<\\@123\\>"));
        assert!(container["components"][4]["content"].as_str().unwrap().contains("<t:1800000000:f>"));
        assert_eq!(v["components"][1]["components"][0]["url"], "https://camos.example/tickets/abc");
        assert_eq!(v["components"][1]["components"][0]["style"], 5);
    }

    #[test]
    fn blog_message_has_picture_and_both_buttons() {
        let msg = WebhookMessage::new("Hello", "Excerpt")
            .link("/blog/1")
            .public_link("https://vaultscope.de/blog/hello")
            .image("https://vaultscope.de/uploads/blog/a.webp");
        let v = discord_payload("blog.published", &msg, Utc::now(), "https://camos.example", false);
        let inner = v["components"][0]["components"].as_array().unwrap();
        assert!(inner.iter().any(|c| c["type"] == 12 && c["items"][0]["media"]["url"] == "https://vaultscope.de/uploads/blog/a.webp"));
        let buttons = v["components"][1]["components"].as_array().unwrap();
        assert_eq!(buttons.len(), 2);
        assert_eq!(buttons[0]["label"], "Read post");
        assert_eq!(buttons[0]["url"], "https://vaultscope.de/blog/hello");
        assert_eq!(buttons[1]["url"], "https://camos.example/blog/1");
        let j = json_payload("blog.published", &msg, Utc::now(), Uuid::nil(), "https://camos.example", false);
        assert_eq!(j["public_url"], "https://vaultscope.de/blog/hello");
    }

    #[test]
    fn unsafe_urls_in_stored_payloads_are_dropped() {
        let mut msg = WebhookMessage::new("x", "");
        msg.public_url = Some("javascript:alert(1)".into());
        msg.image_url = Some("http://insecure.example/a.png".into());
        let v = discord_payload("blog.published", &msg, Utc::now(), "https://camos.example", false);
        assert_eq!(v["components"].as_array().unwrap().len(), 1);
        assert!(!v["components"][0]["components"].as_array().unwrap().iter().any(|c| c["type"] == 12));
    }

    #[test]
    fn blog_urls_are_built_on_the_website() {
        assert_eq!(blog_post_url("https://vaultscope.de", "my-post").as_deref(), Some("https://vaultscope.de/blog/my-post"));
        assert_eq!(blog_post_url("https://vaultscope.de", "a/b?c").as_deref(), Some("https://vaultscope.de/blog/a%2Fb%3Fc"));
        assert_eq!(
            blog_image_url("https://vaultscope.de", "/uploads/blog/x.webp").as_deref(),
            Some("https://vaultscope.de/uploads/blog/x.webp")
        );
        assert_eq!(blog_image_url("https://vaultscope.de", "https://i.example/x.png").as_deref(), Some("https://i.example/x.png"));
        assert!(blog_image_url("https://vaultscope.de", "//evil.io/x.png").is_none());
        assert!(blog_image_url("https://vaultscope.de", "http://x.io/a.png").is_none());
    }

    #[test]
    fn link_button_only_for_relative_paths() {
        let mut msg = WebhookMessage::new("x", "");
        msg.admin_path = Some("//evil.io/x".into());
        let v = discord_payload("order.created", &msg, Utc::now(), "https://camos.example", true);
        assert_eq!(v["components"].as_array().unwrap().len(), 1);
        assert!(v["components"][0]["components"][0]["content"].as_str().unwrap().contains("[Test]"));
    }

    #[test]
    fn signature_matches_reference_hmac() {
        // python: hmac.new(b'secret', b'1700000000.{}', hashlib.sha256).hexdigest()
        assert_eq!(
            sign("secret", 1_700_000_000, b"{}"),
            "sha256=b8569b78799ff9e3cbff0fc2d63a33a2b57f3282abd07c37ae5e8e7d79a5f163"
        );
    }

    #[test]
    fn backoff_grows_and_honours_retry_after() {
        assert_eq!(backoff_secs(1, None), 30.0);
        assert_eq!(backoff_secs(3, None), 120.0);
        assert_eq!(backoff_secs(2, Some(4.5)), 4.5);
        assert_eq!(backoff_secs(30, None), 3600.0);
    }

    #[test]
    fn hints_never_contain_the_token() {
        let h = url_hint("discord", "https://discord.com/api/webhooks/123456789/SECRETTOKEN");
        assert!(!h.contains("SECRET") && h.contains("6789"));
        assert_eq!(url_hint("json", "https://hooks.example.com/abc?k=1"), "hooks.example.com/…");
    }
}
