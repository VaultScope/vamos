//! Outgoing webhook events.
//!
//! Code that wants to announce something calls [`enqueue`]: one SQL statement inserts a
//! pending delivery for every enabled webhook subscribed to that event (none if nobody
//! listens). The API's delivery worker sends them, retries failures and keeps the history.
//! Being plain SQL, this works from the API and from the job runner alike.

use serde::{Deserialize, Serialize};
use sqlx::PgPool;

/// One event a webhook can subscribe to.
#[derive(Debug, Clone, Copy, Serialize, utoipa::ToSchema)]
pub struct EventDef {
    pub id: &'static str,
    pub group: &'static str,
    pub label: &'static str,
    pub description: &'static str,
}

const fn ev(id: &'static str, group: &'static str, label: &'static str, description: &'static str) -> EventDef {
    EventDef { id, group, label, description }
}

/// Every event that is emitted somewhere in the code. Keep ids stable: webhooks store them.
pub const EVENTS: &[EventDef] = &[
    ev("customer.registered", "Customers", "New customer", "Someone created a customer account."),
    ev("order.created", "Orders", "New order", "A customer placed an order (paid or free)."),
    ev("invoice.paid", "Billing", "Invoice paid", "An invoice was paid by card or marked paid by staff."),
    ev("service.provisioned", "Services", "Service ready", "Provisioning finished and the service is running."),
    ev("service.provision_failed", "Services", "Provisioning failed", "A provisioning job failed for good (no retries left)."),
    ev("service.cancelled", "Services", "Service cancelled", "A customer cancelled a service, now or at period end."),
    ev("ticket.created", "Support", "New ticket", "A customer opened a support ticket."),
    ev("ticket.customer_reply", "Support", "Customer replied", "A customer replied to a ticket."),
    ev("provider.sync_failed", "Providers", "Provider sync failed", "A provider catalog sync (manual or scheduled) failed."),
    ev("provider.price_changed", "Providers", "Provider prices changed", "A provider sync found new prices for offers, with old and new prices and the products that use them."),
    ev("product.price_changed", "Products", "Product prices changed", "Customer prices or costs changed (staff edit, markup setting, ReliableSite sync, applied costs), with old and new values."),
    ev("blog.published", "Blog", "Blog post published", "A blog post went live for the first time (sent once per post)."),
    ev("forum.thread_created", "Forum", "New discussion", "A customer opened a discussion in the forum. Names the username, never the customer."),
    ev("forum.reply_created", "Forum", "New reply", "Someone replied in a forum discussion."),
    ev("forum.thread_solved", "Forum", "Discussion solved", "Whoever opened a discussion chose the reply that solved it."),
    ev("forum.post_removed", "Forum", "Post removed by staff", "Staff removed a post or a discussion, with the reason."),
];

pub fn is_known_event(id: &str) -> bool {
    EVENTS.iter().any(|e| e.id == id)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    #[default]
    Info,
    Success,
    Warning,
    Critical,
}

/// What a webhook says. Rendered as Discord components or sent as JSON.
#[derive(Debug, Clone, Serialize, Deserialize, Default, utoipa::ToSchema)]
pub struct WebhookMessage {
    pub title: String,
    #[serde(default)]
    pub summary: String,
    /// Name/value pairs shown as a list (Discord) or a `fields` array (JSON).
    #[serde(default)]
    pub fields: Vec<(String, String)>,
    /// Path inside CAMOS (e.g. `/tickets/…`); turned into an "Open in CAMOS" link.
    #[serde(default)]
    pub admin_path: Option<String>,
    #[serde(default)]
    pub severity: Severity,
    /// Absolute `https://` URL on the public website; shown as a second link button.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_url: Option<String>,
    /// Absolute `https://` image URL; shown as a picture in Discord messages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_url: Option<String>,
    /// Preformatted blocks, shown as code blocks in Discord (`lang` e.g. `diff`) and sent
    /// as-is in JSON.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocks: Vec<CodeBlock>,
    /// Structured data for JSON receivers (for example the full list of price changes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, utoipa::ToSchema)]
pub struct CodeBlock {
    pub title: String,
    /// Code block language hint, e.g. `diff`; empty for plain text.
    #[serde(default)]
    pub lang: String,
    pub body: String,
}

/// Accepts only absolute `https://` URLs without whitespace, quotes or angle brackets.
pub fn safe_https_url(raw: &str) -> Option<String> {
    let s = raw.trim();
    let ok = s.len() <= 1000
        && s.starts_with("https://")
        && s.len() > "https://".len()
        && !s.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '<' | '>' | '"' | '\'' | '`'));
    ok.then(|| s.to_string())
}

impl WebhookMessage {
    pub fn new(title: impl Into<String>, summary: impl Into<String>) -> Self {
        Self { title: title.into(), summary: summary.into(), ..Default::default() }
    }

    pub fn field(mut self, name: impl Into<String>, value: impl ToString) -> Self {
        let value = value.to_string();
        if !value.trim().is_empty() {
            self.fields.push((name.into(), value));
        }
        self
    }

    pub fn link(mut self, admin_path: impl Into<String>) -> Self {
        self.admin_path = Some(admin_path.into());
        self
    }

    pub fn severity(mut self, severity: Severity) -> Self {
        self.severity = severity;
        self
    }

    /// Adds a preformatted block (shown as a code block in Discord).
    pub fn block(mut self, title: impl Into<String>, lang: &str, body: impl Into<String>) -> Self {
        let body = body.into();
        if !body.trim().is_empty() {
            self.blocks.push(CodeBlock { title: title.into(), lang: lang.to_string(), body });
        }
        self
    }

    pub fn details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(details);
        self
    }

    /// Link button to the public website. Ignored unless it is a plain `https://` URL.
    pub fn public_link(mut self, url: &str) -> Self {
        self.public_url = safe_https_url(url);
        self
    }

    /// Picture for the message. Ignored unless it is a plain `https://` URL.
    pub fn image(mut self, url: &str) -> Self {
        self.image_url = safe_https_url(url);
        self
    }
}

/// Queues `message` for every enabled webhook subscribed to `event`. Returns how many deliveries were queued.
///
/// Accepts a pool or a connection, so it can run inside the caller's transaction.
pub async fn enqueue<'e>(
    executor: impl sqlx::PgExecutor<'e>,
    event: &str,
    message: &WebhookMessage,
) -> Result<u64, sqlx::Error> {
    debug_assert!(is_known_event(event), "unknown webhook event {event}");
    let payload = serde_json::to_value(message).unwrap_or_default();
    let res = sqlx::query(
        "INSERT INTO webhook_deliveries (webhook_id, event, payload)
         SELECT id, $1, $2 FROM webhooks WHERE enabled AND $1 = ANY(events)",
    )
    .bind(event)
    .bind(payload)
    .execute(executor)
    .await?;
    Ok(res.rows_affected())
}

/// Like [`enqueue`] but never fails the caller: errors are logged. Use in request handlers and jobs.
pub async fn enqueue_logged(pool: &PgPool, event: &str, message: WebhookMessage) {
    if let Err(e) = enqueue(pool, event, &message).await {
        tracing::warn!(event, error = %e, "failed to queue webhook event");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_ids_are_unique_and_dotted() {
        let mut ids: Vec<_> = EVENTS.iter().map(|e| e.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), EVENTS.len());
        assert!(EVENTS.iter().all(|e| e.id.contains('.') && !e.label.is_empty()));
    }

    #[test]
    fn message_builder_skips_empty_fields() {
        let m = WebhookMessage::new("T", "S").field("A", "1").field("B", "  ").link("/x");
        assert_eq!(m.fields, vec![("A".to_string(), "1".to_string())]);
        assert_eq!(m.admin_path.as_deref(), Some("/x"));
        let v = serde_json::to_value(&m).unwrap();
        assert_eq!(v["severity"], "info");
        assert!(v.get("public_url").is_none() && v.get("image_url").is_none());
    }

    #[test]
    fn links_and_images_must_be_plain_https() {
        let m = WebhookMessage::new("T", "").public_link(" https://vaultscope.de/blog/x ").image("https://cdn.example/a.webp");
        assert_eq!(m.public_url.as_deref(), Some("https://vaultscope.de/blog/x"));
        assert_eq!(m.image_url.as_deref(), Some("https://cdn.example/a.webp"));
        for bad in ["http://x.io/a", "javascript:alert(1)", "/uploads/a.webp", "https://", "https://x.io/a b", "https://x.io/<a>"] {
            assert!(safe_https_url(bad).is_none(), "{bad}");
        }
        // Old queued payloads without the new keys still parse.
        let old: WebhookMessage = serde_json::from_value(serde_json::json!({"title": "T"})).unwrap();
        assert!(old.public_url.is_none());
    }
}
