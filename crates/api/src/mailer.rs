use chrono::{Datelike, Utc};
use uuid::Uuid;
use vaultscope_db::models::EmailDeliveryStatus;

use crate::state::AppState;

/// Strips CR, LF, and NUL bytes from email header values to prevent SMTP header injection.
pub fn sanitize_email_header(value: &str) -> String {
    value.replace(['\r', '\n', '\0'], "")
}

/// Asynchronously dispatches an email via SMTP and writes an audit entry into `email_log`.
pub async fn send_email(
    state: &AppState,
    to_email: &str,
    subject: &str,
    body: &str,
    template_id: Option<Uuid>,
) -> bool {
    send_email_with_attachment(state, to_email, subject, body, template_id, None).await
}

/// A file attached to an email: file name, MIME type and bytes.
pub struct EmailAttachment {
    pub filename: String,
    pub content_type: String,
    pub bytes: Vec<u8>,
}

/// Like [`send_email`], with an optional file attachment.
pub async fn send_email_with_attachment(
    state: &AppState,
    to_email: &str,
    subject: &str,
    body: &str,
    template_id: Option<Uuid>,
    attachment: Option<EmailAttachment>,
) -> bool {
    dispatch_email(state, to_email, subject, body, template_id, attachment, false).await
}

/// Like [`send_email`], but `body` is sent as HTML (used for CAMOS email templates).
pub async fn send_html_email(
    state: &AppState,
    to_email: &str,
    subject: &str,
    body: &str,
    template_id: Option<Uuid>,
) -> bool {
    dispatch_email(state, to_email, subject, body, template_id, None, true).await
}

async fn dispatch_email(
    state: &AppState,
    to_email: &str,
    subject: &str,
    body: &str,
    template_id: Option<Uuid>,
    attachment: Option<EmailAttachment>,
    html: bool,
) -> bool {
    let safe_subject = sanitize_email_header(subject);
    let Some(smtp_host) = state.config.smtp_relay_host() else {
        tracing::warn!("SMTP is not configured (SMTP_HOST unset); not sending \"{}\" to {}", safe_subject, to_email);
        let _ = record_email_log(state, to_email, &safe_subject, template_id, EmailDeliveryStatus::Failed, Some("SMTP is not configured")).await;
        return false;
    };
    let smtp_user = state.config.smtp_username.clone().unwrap_or_else(|| "support@vaultscope.de".to_string());
    let smtp_pass = state.config.smtp_password.clone().unwrap_or_default();
    let smtp_from = state.config.smtp_from.clone().unwrap_or_else(|| "support@vaultscope.de".to_string());

    if to_email.contains(['\r', '\n', '\0']) || smtp_from.contains(['\r', '\n', '\0']) {
        tracing::warn!("Rejected email address containing header control characters");
        let _ = record_email_log(state, &sanitize_email_header(to_email), &safe_subject, template_id, EmailDeliveryStatus::Failed, Some("Invalid email address format")).await;
        return false;
    }

    let (from_addr, to_addr) = match (smtp_from.parse(), to_email.parse()) {
        (Ok(f), Ok(t)) => (f, t),
        _ => {
            tracing::warn!("Invalid email address format for dispatch: {} or {}", smtp_from, to_email);
            let _ = record_email_log(state, to_email, &safe_subject, template_id, EmailDeliveryStatus::Failed, Some("Invalid email address format")).await;
            return false;
        }
    };

    let builder = lettre::Message::builder().from(from_addr).to(to_addr).subject(&safe_subject);
    let built = match attachment {
        // HTML-only mail is penalised by spam filters, so send a plain-text twin as well.
        None if html => builder.multipart(lettre::message::MultiPart::alternative_plain_html(
            html_to_text(body),
            body.to_string(),
        )),
        None => builder.body(body.to_string()),
        Some(file) => {
            let content_type = lettre::message::header::ContentType::parse(&file.content_type)
                .unwrap_or(lettre::message::header::ContentType::TEXT_PLAIN);
            let text_part = if html {
                lettre::message::SinglePart::html(body.to_string())
            } else {
                lettre::message::SinglePart::plain(body.to_string())
            };
            builder.multipart(
                lettre::message::MultiPart::mixed()
                    .singlepart(text_part)
                    .singlepart(
                        lettre::message::Attachment::new(sanitize_email_header(&file.filename))
                            .body(file.bytes, content_type),
                    ),
            )
        }
    };
    let email = match built
    {
        Ok(m) => m,
        Err(e) => {
            tracing::warn!("Failed to build MIME email: {}", e);
            let _ = record_email_log(state, to_email, &safe_subject, template_id, EmailDeliveryStatus::Failed, Some(&e.to_string())).await;
            return false;
        }
    };

    let creds = lettre::transport::smtp::authentication::Credentials::new(smtp_user, smtp_pass);
    let mailer = match lettre::SmtpTransport::relay(&smtp_host) {
        Ok(builder) => builder
            .credentials(creds)
            .timeout(Some(std::time::Duration::from_secs(15)))
            .build(),
        Err(e) => {
            tracing::warn!("Failed to resolve SMTP relay {}: {}", smtp_host, e);
            let _ = record_email_log(state, to_email, &safe_subject, template_id, EmailDeliveryStatus::Failed, Some(&e.to_string())).await;
            return false;
        }
    };

    let res = tokio::task::spawn_blocking(move || lettre::Transport::send(&mailer, &email)).await;
    match res {
        Ok(Ok(_)) => {
            tracing::info!("Dispatched email to {} with subject: {}", to_email, safe_subject);
            let _ = record_email_log(state, to_email, &safe_subject, template_id, EmailDeliveryStatus::Delivered, None).await;
            true
        }
        Ok(Err(e)) => {
            tracing::warn!("SMTP transport error sending to {}: {}", to_email, e);
            let _ = record_email_log(state, to_email, &safe_subject, template_id, EmailDeliveryStatus::Failed, Some(&e.to_string())).await;
            false
        }
        Err(e) => {
            tracing::warn!("SMTP dispatch task join error sending to {}: {}", to_email, e);
            let _ = record_email_log(state, to_email, &safe_subject, template_id, EmailDeliveryStatus::Failed, Some("Email dispatch task failed")).await;
            false
        }
    }
}

async fn record_email_log(
    state: &AppState,
    recipient: &str,
    subject: &str,
    template_id: Option<Uuid>,
    status: EmailDeliveryStatus,
    error: Option<&str>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"INSERT INTO email_log (id, recipient, subject, template_id, status, error, sent_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7)"#,
    )
    .bind(Uuid::now_v7())
    .bind(recipient)
    .bind(subject)
    .bind(template_id)
    .bind(status)
    .bind(error)
    .bind(Utc::now())
    .execute(&state.db)
    .await?;

    Ok(())
}

fn extract_href(tag: &str) -> Option<String> {
    let idx = tag.to_ascii_lowercase().find("href=")?;
    let rest = &tag[idx + 5..];
    let quote = rest.chars().next()?;
    if quote == '"' || quote == '\'' {
        let inner = &rest[1..];
        let end = inner.find(quote)?;
        Some(inner[..end].to_string())
    } else {
        rest.split_whitespace().next().map(str::to_string)
    }
}

/// Position of the next `<` that really opens a tag (`<p`, `</p`, `<!--`), so "a < b" stays text.
fn find_tag_start(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    (0..bytes.len()).find(|&i| {
        bytes[i] == b'<'
            && bytes
                .get(i + 1)
                .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'/' || *c == b'!')
    })
}

/// Plain-text version of an HTML template body. Links keep their address in brackets so
/// buttons such as "Reset Password" stay usable in text-only mail clients.
pub fn html_to_text(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut href: Option<String> = None;
    let mut rest = html;
    while let Some(lt) = find_tag_start(rest) {
        out.push_str(&rest[..lt]);
        let after = &rest[lt + 1..];
        let Some(gt) = after.find('>') else {
            rest = &rest[lt..];
            break;
        };
        let tag = &after[..gt];
        rest = &after[gt + 1..];
        let closing = tag.starts_with('/');
        let name: String = tag
            .trim_start_matches('/')
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric())
            .collect::<String>()
            .to_ascii_lowercase();
        match name.as_str() {
            "br" | "p" | "div" | "li" | "tr" | "blockquote" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                out.push('\n')
            }
            "a" if !closing => href = extract_href(tag),
            "a" => {
                if let Some(h) = href.take() {
                    if !h.is_empty() && !h.starts_with('#') {
                        out.push_str(&format!(" ({h})"));
                    }
                }
            }
            _ => {}
        }
    }
    out.push_str(rest);

    let decoded = out
        .replace("&nbsp;", " ")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&amp;", "&");
    let mut lines: Vec<&str> = Vec::new();
    let mut previous_blank = false;
    for line in decoded.lines() {
        let line = line.trim();
        if line.is_empty() {
            if !previous_blank && !lines.is_empty() {
                lines.push("");
            }
            previous_blank = true;
        } else {
            lines.push(line);
            previous_blank = false;
        }
    }
    lines.join("\n").trim().to_string()
}

fn escape_html(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

/// Replaces `{{name}}` placeholders in a single pass, so a value that itself contains `{{...}}`
/// is never expanded again. Unknown placeholders are left as written. With `html_escape` the
/// values are HTML-escaped (template bodies); subjects are plain text and use raw values.
pub fn render_template(text: &str, vars: &[(&str, String)], html_escape: bool) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            out.push_str(&rest[start..]);
            return out;
        };
        let key = after[..end].trim();
        match vars.iter().find(|(k, _)| *k == key) {
            Some((_, value)) if html_escape => out.push_str(&escape_html(value).replace('\n', "<br>")),
            Some((_, value)) => out.push_str(value),
            None => out.push_str(&rest[start..start + 2 + end + 2]),
        }
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    out
}

/// What happened when a CAMOS email template was asked to send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TemplateOutcome {
    /// Rendered and accepted by SMTP for at least one recipient.
    Sent,
    /// The template is enabled but SMTP delivery failed (the reason is in `email_log`).
    Failed,
    /// The template exists but was switched off in CAMOS.
    Disabled,
    /// No template with that name exists (deleted, or never seeded).
    Missing,
}

/// A text setting from the `settings` table (JSON string), if set and non-empty.
async fn setting_text(state: &AppState, key: &str) -> Option<String> {
    let value: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT value FROM settings WHERE key = $1")
            .bind(key)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
    value
        .and_then(|v| v.as_str().map(|s| s.trim().to_string()))
        .filter(|s| !s.is_empty())
}

/// The "Global Variables" listed in the CAMOS template editor, available in every template.
/// `company_*` can be overridden with settings of the same name; the defaults are the sender
/// line printed on every invoice.
pub async fn global_vars(state: &AppState) -> Vec<(&'static str, String)> {
    let base = state.config.storefront_url.trim_end_matches('/').to_string();
    let company_name = setting_text(state, "company_name")
        .await
        .unwrap_or_else(|| "VaultScope".to_string());
    let company_address = setting_text(state, "company_address").await.unwrap_or_else(|| {
        "Anton Schmidt, Gottlob-Spiess-Strasse 2, 74343 Sachsenheim, Deutschland".to_string()
    });
    let company_email = match setting_text(state, "company_email").await {
        Some(v) => v,
        None => state
            .config
            .smtp_from
            .clone()
            .unwrap_or_else(|| "support@vaultscope.de".to_string()),
    };
    let company_phone = setting_text(state, "company_phone").await.unwrap_or_default();
    vec![
        ("company_name", company_name),
        ("company_address", company_address),
        ("company_email", company_email),
        ("company_phone", company_phone),
        ("tos_url", format!("{base}/legal/terms")),
        ("privacy_url", format!("{base}/legal/privacy")),
        ("refund_url", format!("{base}/legal/cancellation")),
        ("imprint_url", format!("{base}/legal/imprint")),
        ("storefront_url", base),
        ("current_year", Utc::now().year().to_string()),
    ]
}

/// Renders the CAMOS template called `template_name` and sends it to every address in
/// `recipients`. Global variables are added to `vars`; a variable passed in `vars` wins.
pub async fn send_template_to(
    state: &AppState,
    template_name: &str,
    recipients: &[String],
    vars: &[(&str, String)],
) -> TemplateOutcome {
    let template: Option<vaultscope_db::models::EmailTemplate> =
        match sqlx::query_as("SELECT * FROM email_templates WHERE name = $1")
            .bind(template_name)
            .fetch_optional(&state.db)
            .await
        {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!("Failed to load email template \"{}\": {}", template_name, e);
                return TemplateOutcome::Failed;
            }
        };
    let Some(template) = template else {
        tracing::warn!("Email template \"{}\" does not exist", template_name);
        return TemplateOutcome::Missing;
    };
    if !template.enabled {
        tracing::info!("Email template \"{}\" is disabled in CAMOS; not sending", template_name);
        return TemplateOutcome::Disabled;
    }

    let mut all: Vec<(&str, String)> = vars.to_vec();
    all.extend(global_vars(state).await);
    let subject = render_template(&template.subject, &all, false);
    let body = render_template(&template.body, &all, true);

    let mut sent = false;
    for to in recipients {
        if send_html_email(state, to, &subject, &body, Some(template.id)).await {
            sent = true;
        }
    }
    if sent {
        TemplateOutcome::Sent
    } else {
        TemplateOutcome::Failed
    }
}

/// Sends a notification through its CAMOS template.
///
/// * Template missing: the `fallback` (subject, plain-text body) is sent instead, if there is one.
/// * Template disabled in CAMOS: nothing is sent, unless `essential` (account verification and
///   password reset must not be switchable off by accident), which sends the fallback.
///
/// Returns whether an email was accepted by SMTP.
pub async fn notify(
    state: &AppState,
    template_name: &str,
    recipients: &[String],
    vars: &[(&str, String)],
    fallback: Option<(String, String)>,
    essential: bool,
) -> bool {
    match send_template_to(state, template_name, recipients, vars).await {
        TemplateOutcome::Sent => true,
        TemplateOutcome::Failed => false,
        TemplateOutcome::Disabled if !essential => false,
        TemplateOutcome::Disabled | TemplateOutcome::Missing => {
            let Some((subject, body)) = fallback else {
                return false;
            };
            let mut sent = false;
            for to in recipients {
                if send_email(state, to, &subject, &body, None).await {
                    sent = true;
                }
            }
            sent
        }
    }
}

fn customer_vars(name: &str, email: &str) -> Vec<(&'static str, String)> {
    vec![
        ("name", name.to_string()),
        ("customer_name", name.to_string()),
        ("customer_email", email.to_string()),
    ]
}

/// Variables with believable sample values for every template, used by the CAMOS "Send Test".
pub async fn sample_vars(state: &AppState, recipient: &str) -> Vec<(&'static str, String)> {
    let base = state.config.storefront_url.trim_end_matches('/').to_string();
    let due = (Utc::now() + chrono::Duration::days(7)).format("%Y-%m-%d").to_string();
    let mut vars = customer_vars("Test Customer", recipient);
    vars.extend([
        ("login_url", format!("{base}/login")),
        ("verification_url", format!("{base}/verify-email?token=sample-token")),
        ("reset_url", format!("{base}/reset-password?token=sample-token")),
        ("expires_in", "1 hour".to_string()),
        ("service_name", "Cloud VPS Starter".to_string()),
        ("service_url", format!("{base}/dashboard/vps/sample")),
        ("username", "root".to_string()),
        ("password", "Available in your dashboard".to_string()),
        ("terminated_at", Utc::now().format("%Y-%m-%d").to_string()),
        ("invoice_id", "INV-202612-000123".to_string()),
        ("invoice_number", "INV-202612-000123".to_string()),
        ("amount", "9.99".to_string()),
        ("total", "9.99".to_string()),
        ("currency", "EUR".to_string()),
        ("due_date", due),
        ("invoice_url", format!("{base}/dashboard/profile/billing")),
        ("payment_url", format!("{base}/dashboard/profile/billing")),
        ("ticket_id", "TKT-1234".to_string()),
        ("ticket_number", "TKT-1234".to_string()),
        ("ticket_subject", "Sample ticket subject".to_string()),
        ("ticket_url", format!("{base}/dashboard/support/sample")),
        ("reply_text", "This is a sample reply from our support team.".to_string()),
    ]);
    vars
}

struct TicketContext {
    id: Uuid,
    ticket_number: String,
    subject: String,
    name: String,
    email: String,
    url: String,
}

async fn load_ticket_context(state: &AppState, ticket_id: Uuid) -> Option<TicketContext> {
    let ticket: Option<(String, String, Uuid)> =
        match sqlx::query_as("SELECT ticket_number, subject, customer_id FROM tickets WHERE id = $1")
            .bind(ticket_id)
            .fetch_optional(&state.db)
            .await
        {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("Failed to query ticket {} for notification: {}", ticket_id, e);
                return None;
            }
        };
    let (ticket_number, subject, customer_id) = ticket?;
    let (name, email): (String, String) = sqlx::query_as("SELECT name, email FROM customers WHERE id = $1")
        .bind(customer_id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten()?;
    let url = format!(
        "{}/dashboard/support/{}",
        state.config.storefront_url.trim_end_matches('/'),
        ticket_id
    );
    Some(TicketContext { id: ticket_id, ticket_number, subject, name, email, url })
}

fn ticket_vars(ctx: &TicketContext) -> Vec<(&'static str, String)> {
    let mut vars = customer_vars(&ctx.name, &ctx.email);
    vars.extend([
        ("ticket_id", ctx.ticket_number.clone()),
        ("ticket_number", ctx.ticket_number.clone()),
        ("ticket_subject", ctx.subject.clone()),
        ("ticket_url", ctx.url.clone()),
    ]);
    vars
}

/// Spawns a background task that tells the customer their ticket was received
/// (CAMOS template "Ticket Opened").
pub fn spawn_ticket_opened_notification(state: AppState, ticket_id: Uuid) {
    tokio::spawn(async move {
        let Some(ctx) = load_ticket_context(&state, ticket_id).await else {
            return;
        };
        notify(&state, "Ticket Opened", std::slice::from_ref(&ctx.email), &ticket_vars(&ctx), None, false).await;
    });
}

/// Spawns a background task that tells the customer their ticket was closed
/// (CAMOS template "Ticket Closed").
pub fn spawn_ticket_closed_notification(state: AppState, ticket_id: Uuid) {
    tokio::spawn(async move {
        let Some(ctx) = load_ticket_context(&state, ticket_id).await else {
            return;
        };
        notify(&state, "Ticket Closed", std::slice::from_ref(&ctx.email), &ticket_vars(&ctx), None, false).await;
    });
}

/// Spawns a background task to notify the customer of a staff reply to their ticket
/// (CAMOS template "Ticket Reply").
pub fn spawn_staff_reply_notification(
    state: AppState,
    ticket_id: Uuid,
    message_content: String,
) {
    tokio::spawn(async move {
        let Some(ctx) = load_ticket_context(&state, ticket_id).await else {
            return;
        };
        let mut vars = ticket_vars(&ctx);
        vars.push(("reply_text", message_content.clone()));

        let fallback_subject = format!("[Ticket #{}] Support Reply: {}", &ctx.id.to_string()[..8], ctx.subject);
        let fallback_body = format!(
            "Hello {},\n\nOur support team has posted a reply to your ticket \"{}\":\n\n----------------------------------------\n{}\n----------------------------------------\n\nYou can reply directly by logging into your VaultScope Customer Portal:\n{}\n\nBest regards,\nVaultScope Support Team",
            ctx.name, ctx.subject, message_content, ctx.url
        );
        notify(
            &state,
            "Ticket Reply",
            std::slice::from_ref(&ctx.email),
            &vars,
            Some((fallback_subject, fallback_body)),
            false,
        )
        .await;
    });
}

/// Spawns a background task to notify support staff of a customer reply.
pub fn spawn_customer_reply_notification(
    state: AppState,
    ticket_id: Uuid,
    message_content: String,
) {
    tokio::spawn(async move {
        let ticket_opt: Option<(String, Option<Uuid>, Uuid)> = match sqlx::query_as(
            "SELECT subject, assignee_id, customer_id FROM tickets WHERE id = $1"
        )
        .bind(ticket_id)
        .fetch_optional(&state.db)
        .await
        {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("Failed to query ticket {}: {}", ticket_id, e);
                return;
            }
        };

        if let Some((subject, assigned_to, customer_id)) = ticket_opt {
            let customer_name: String = sqlx::query_scalar(
                "SELECT name FROM customers WHERE id = $1"
            )
            .bind(customer_id)
            .fetch_optional(&state.db)
            .await
            .unwrap_or(None)
            .unwrap_or_else(|| "Customer".to_string());

            let mut staff_email = "support@vaultscope.de".to_string();
            let mut staff_name = "Support Team".to_string();

            if let Some(staff_id) = assigned_to {
                let staff_res: Result<Option<(String, String)>, sqlx::Error> = sqlx::query_as(
                    "SELECT username, email FROM staff WHERE id = $1"
                )
                .bind(staff_id)
                .fetch_optional(&state.db)
                .await;

                if let Ok(Some((s_name, s_email))) = staff_res {
                    staff_name = s_name;
                    staff_email = s_email;
                }
            }

            let email_subject = format!("[Action Required] New Customer Reply on Ticket #{}: {}", &ticket_id.to_string()[..8], subject);
            let body = format!(
                "Hello {},\n\n{} has added a new reply to Ticket \"{}\" (ID: {}):\n\n----------------------------------------\n{}\n----------------------------------------\n\nOpen CAMOS to respond:\nhttps://admin.vaultscope.de/tickets/{}\n\nVaultScope Internal Notification",
                staff_name, customer_name, subject, ticket_id, message_content, ticket_id
            );

            send_email(&state, &staff_email, &email_subject, &body, None).await;
        }
    });
}

pub fn is_dedicated_product(provider: &str, category: &str) -> bool {
    let prov = provider.trim().to_ascii_lowercase();
    let cat = category.trim().to_ascii_lowercase();
    prov == "reliablesite"
        || prov == "vaultscope_dedicated"
        || cat == "dedicated"
        || cat == "ds"
        || cat == "bare-metal"
}

/// Whether a provisioned service is an SFTP storage box (different access details than a server).
fn welcome_is_sftp(service_name: &str, response_payload: &serde_json::Value) -> bool {
    response_payload.get("sftpgo_user").is_some()
        || response_payload.get("raw_response").and_then(|r| r.get("sftpgo_user")).is_some()
        || service_name.to_lowercase().contains("sftp")
        || service_name.to_lowercase().contains("storage")
}

#[allow(clippy::too_many_arguments)]
pub fn build_service_welcome_email(
    customer_name: &str,
    service_name: &str,
    service_id: Uuid,
    hostname: &str,
    quota: i32,
    is_trial: bool,
    price: rust_decimal::Decimal,
    provider: &str,
    category: &str,
    response_payload: &serde_json::Value,
) -> (String, String) {
    let is_dedicated = is_dedicated_product(provider, category);
    let is_sftp = welcome_is_sftp(service_name, response_payload);

    if is_sftp {
        let email_subject = format!("[VaultScope] Your service is ready: {}", service_name);
        let username = response_payload
            .get("resource_id")
            .and_then(|v| v.as_str())
            .or_else(|| {
                response_payload
                    .get("raw_response")
                    .and_then(|r| r.get("sftpgo_user"))
                    .and_then(|u| u.get("username"))
                    .and_then(|v| v.as_str())
            })
            .unwrap_or("vs_user");
        let password = "[Shown in Encrypted Customer Dashboard]";
        let billing_line = if is_trial {
            format!("Subscription: Free Trial ({} GB - auto-upgrades to full plan on renewal)", quota)
        } else {
            format!("Subscription: Regular Plan ({} GB) - €{}/mo", quota, price)
        };
        let details_block = format!(
            "SERVICE DETAILS & ACCESS CREDENTIALS\n----------------------------------------\nProduct: {}\n{}\nStorage Quota: {} GB\n\nProtocol: SFTP (SSH File Transfer Protocol) / FTPS / WebDAV\nHost: {}\nPort: 2022 (SFTP)\nUsername: {}\nPassword: {}\n----------------------------------------\n\nManage your service in Dashboard: https://vaultscope.de/dashboard/sftp",
            service_name, billing_line, quota, hostname, username, password
        );
        let body = format!(
            "Hello {},\n\nThank you for choosing VaultScope!\n\nYour service \"{}\" has been successfully provisioned and is now active.\n\n{}\n\nYou can access your service, manage configuration, or view billing anytime in your VaultScope Portal:\nhttps://vaultscope.de/dashboard\n\nIf you have any questions or require support, our team is available via your dashboard:\nhttps://vaultscope.de/dashboard/support\n\nBest regards,\nThe VaultScope Team\nhttps://vaultscope.de",
            customer_name, service_name, details_block
        );
        return (email_subject, body);
    }

    let ip_opt = response_payload
        .get("ip")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let dashboard_path = if is_dedicated { "ds" } else { "vps" };
    let billing_line = if is_trial {
        "Subscription: Free Trial".to_string()
    } else {
        format!("Subscription: Regular Plan - €{}", price)
    };

    if is_dedicated && ip_opt.is_none() {
        let email_subject = format!(
            "[VaultScope] Dedicated Server Provisioning Started: {}",
            service_name
        );
        let body = format!(
            "Hello {},\n\nThank you for your payment! Your dedicated server order \"{}\" has been submitted to hardware provisioning.\n\nPROVISIONING TIMELINE\n----------------------------------------\nProduct: {}\n{}\nHostname: {}\nProvisioning Time: Up to 7 business days (regularly after payment has succeeded)\n----------------------------------------\n\nDedicated server provisioning regularly takes up to 7 business days after payment succeeds. Once hardware setup, OS installation, and network allocation are complete, your IP address, credentials, and IPMI/KVM console will appear in your dashboard:\nhttps://vaultscope.de/dashboard/ds/{}\n\nIf you have any questions or require support, our team is available via your dashboard:\nhttps://vaultscope.de/dashboard/support\n\nBest regards,\nThe VaultScope Team\nhttps://vaultscope.de",
            customer_name, service_name, service_name, billing_line, hostname, service_id
        );
        return (email_subject, body);
    }

    let ip = ip_opt.unwrap_or("Assigned in Dashboard");
    let root_pass = "[Shown in Encrypted Customer Dashboard]";
    let email_subject = format!("[VaultScope] Your service is ready: {}", service_name);
    let details_block = format!(
        "SERVICE DETAILS & ACCESS CREDENTIALS\n----------------------------------------\nProduct: {}\n{}\n\nIP Address: {}\nHostname: {}\nSSH Port: 22\nUsername: root\nRoot Password: {}\n----------------------------------------\n\nManage your server in Dashboard: https://vaultscope.de/dashboard/{}/{}",
        service_name, billing_line, ip, hostname, root_pass, dashboard_path, service_id
    );
    let body = format!(
        "Hello {},\n\nThank you for choosing VaultScope!\n\nYour service \"{}\" has been successfully provisioned and is now active.\n\n{}\n\nYou can access your service, manage configuration, or view billing anytime in your VaultScope Portal:\nhttps://vaultscope.de/dashboard\n\nIf you have any questions or require support, our team is available via your dashboard:\nhttps://vaultscope.de/dashboard/support\n\nBest regards,\nThe VaultScope Team\nhttps://vaultscope.de",
        customer_name, service_name, details_block
    );
    (email_subject, body)
}

/// Spawns a background task to notify the customer right after payment & order placement.
pub fn spawn_order_confirmation_notification(
    state: AppState,
    customer_id: Uuid,
    service_name: String,
    provider: String,
    category: String,
    service_id: Uuid,
    paid_total: Option<rust_decimal::Decimal>,
) {
    tokio::spawn(async move {
        let customer_opt: Option<(String, String)> =
            sqlx::query_as("SELECT name, email FROM customers WHERE id = $1")
                .bind(customer_id)
                .fetch_optional(&state.db)
                .await
                .unwrap_or(None);

        let Some((name, email)) = customer_opt else {
            return;
        };

        let is_dedicated = is_dedicated_product(&provider, &category);
        let paid_line = paid_total
            .map(|t| format!("Amount Paid: €{:.2}\n", t))
            .unwrap_or_default();

        let (subject, body) = if is_dedicated {
            (
                format!("[VaultScope] Payment Received — Dedicated Server Order Confirmed: {}", service_name),
                format!(
                    "Hello {},\n\nThank you for your order! Your payment has succeeded and your dedicated server \"{}\" is now queued for hardware provisioning.\n\nORDER SUMMARY\n----------------------------------------\nServer: {}\n{}Provisioning Time: Regularly up to 7 business days after payment succeeds\n----------------------------------------\n\nPlease note that dedicated server provisioning regularly takes up to 7 business days after payment succeeds. You will receive updates by email once hardware setup and network configuration are ready, and you can track your server status anytime in your dashboard:\n{}/dashboard/ds/{}\n\nBest regards,\nThe VaultScope Team",
                    name,
                    service_name,
                    service_name,
                    paid_line,
                    state.config.storefront_url.trim_end_matches('/'),
                    service_id
                ),
            )
        } else {
            (
                format!("[VaultScope] Order Confirmed: {}", service_name),
                format!(
                    "Hello {},\n\nThank you for your order! Your payment has succeeded and provisioning has started for \"{}\".\n\n{}You can view status and credentials in your dashboard:\n{}/dashboard\n\nBest regards,\nThe VaultScope Team",
                    name,
                    service_name,
                    paid_line,
                    state.config.storefront_url.trim_end_matches('/')
                ),
            )
        };

        send_billing_email_with_cc(&state, customer_id, &email, &subject, &body).await;
    });
}

/// Spawns a background task to notify the customer that their ordered service is provisioned and ready
/// (CAMOS template "Service Provisioned").
pub fn spawn_service_welcome_notification(
    state: AppState,
    service_id: Uuid,
    response_payload: serde_json::Value,
) {
    tokio::spawn(async move {
        let service_res = sqlx::query_as::<_, (Uuid, String, Option<String>, Option<i32>, bool, rust_decimal::Decimal, String, String)>(
            "SELECT s.customer_id, s.name, s.hostname, s.quota_gb, s.is_trial, s.price, p.provider, p.category FROM services s JOIN products p ON p.id = s.product_id WHERE s.id = $1"
        )
        .bind(service_id)
        .fetch_optional(&state.db)
        .await;

        let (customer_id, service_name, hostname_opt, quota_gb_opt, is_trial, price, provider, category) = match service_res {
            Ok(Some(row)) => row,
            Ok(None) => {
                tracing::warn!("Service {} not found for welcome notification", service_id);
                return;
            }
            Err(e) => {
                tracing::warn!("Failed to fetch service for welcome notification {}: {}", service_id, e);
                return;
            }
        };

        let customer_opt: Option<(String, String)> = sqlx::query_as(
            "SELECT name, email FROM customers WHERE id = $1"
        )
        .bind(customer_id)
        .fetch_optional(&state.db)
        .await
        .unwrap_or(None);

        let (customer_name, customer_email) = match customer_opt {
            Some(row) => row,
            None => {
                tracing::warn!("Customer {} not found for service welcome notification", customer_id);
                return;
            }
        };

        let hostname = hostname_opt.unwrap_or_else(|| "sftp.vaultscope.de".to_string());
        let quota = quota_gb_opt.unwrap_or(25);
        let (email_subject, body) = build_service_welcome_email(
            &customer_name,
            &service_name,
            service_id,
            &hostname,
            quota,
            is_trial,
            price,
            &provider,
            &category,
            &response_payload,
        );

        let is_dedicated = is_dedicated_product(&provider, &category);
        let has_ip = response_payload
            .get("ip")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        if is_dedicated && !has_ip {
            // Hardware is still being set up, so the "service is ready" template would be wrong;
            // the customer gets the provisioning-timeline mail instead.
            send_email(&state, &customer_email, &email_subject, &body, None).await;
            return;
        }

        let is_sftp = welcome_is_sftp(&service_name, &response_payload);
        let base = state.config.storefront_url.trim_end_matches('/').to_string();
        let service_url = if is_sftp {
            format!("{base}/dashboard/sftp")
        } else if is_dedicated {
            format!("{base}/dashboard/ds/{service_id}")
        } else if matches!(provider.as_str(), "ocd_engine" | "odp" | "ocd" | "pelican") {
            format!("{base}/dashboard/odp/{service_id}")
        } else {
            format!("{base}/dashboard/vps/{service_id}")
        };
        let username = if is_sftp {
            response_payload
                .get("resource_id")
                .and_then(|v| v.as_str())
                .or_else(|| {
                    response_payload
                        .get("raw_response")
                        .and_then(|r| r.get("sftpgo_user"))
                        .and_then(|u| u.get("username"))
                        .and_then(|v| v.as_str())
                })
                .unwrap_or("vs_user")
                .to_string()
        } else {
            "root".to_string()
        };
        let mut vars = customer_vars(&customer_name, &customer_email);
        vars.extend([
            ("service_name", service_name.clone()),
            ("service_url", service_url),
            ("username", username),
            // Credentials are never sent by email; they are shown once in the dashboard.
            ("password", "Available in your dashboard".to_string()),
        ]);
        notify(
            &state,
            "Service Provisioned",
            std::slice::from_ref(&customer_email),
            &vars,
            Some((email_subject, body)),
            false,
        )
        .await;
    });
}

/// Tells the customer a service was suspended for an unpaid invoice (CAMOS template "Service Suspended").
pub fn spawn_service_suspended_notification(state: AppState, service_id: Uuid, invoice_id: Option<Uuid>) {
    tokio::spawn(async move {
        let service: Option<(Uuid, String)> =
            sqlx::query_as("SELECT customer_id, name FROM services WHERE id = $1")
                .bind(service_id)
                .fetch_optional(&state.db)
                .await
                .ok()
                .flatten();
        let Some((customer_id, service_name)) = service else {
            return;
        };
        let customer: Option<(String, String)> =
            sqlx::query_as("SELECT name, email FROM customers WHERE id = $1")
                .bind(customer_id)
                .fetch_optional(&state.db)
                .await
                .ok()
                .flatten();
        let Some((name, email)) = customer else {
            return;
        };
        let invoice_number: String = match invoice_id {
            Some(id) => sqlx::query_scalar("SELECT invoice_number FROM invoices WHERE id = $1")
                .bind(id)
                .fetch_optional(&state.db)
                .await
                .ok()
                .flatten()
                .unwrap_or_default(),
            None => String::new(),
        };
        let billing_url = format!(
            "{}/dashboard/profile/billing",
            state.config.storefront_url.trim_end_matches('/')
        );
        let mut vars = customer_vars(&name, &email);
        vars.extend([
            ("service_name", service_name),
            ("invoice_id", invoice_number.clone()),
            ("invoice_number", invoice_number),
            ("invoice_url", billing_url.clone()),
            ("payment_url", billing_url),
        ]);
        let recipients = billing_recipients(&state, customer_id, &email).await;
        notify(&state, "Service Suspended", &recipients, &vars, None, false).await;
    });
}

/// Tells the customer a service was terminated (CAMOS template "Service Terminated").
pub fn spawn_service_terminated_notification(state: AppState, service_id: Uuid) {
    tokio::spawn(async move {
        let service: Option<(Uuid, String)> =
            sqlx::query_as("SELECT customer_id, name FROM services WHERE id = $1")
                .bind(service_id)
                .fetch_optional(&state.db)
                .await
                .ok()
                .flatten();
        let Some((customer_id, service_name)) = service else {
            return;
        };
        let customer: Option<(String, String)> =
            sqlx::query_as("SELECT name, email FROM customers WHERE id = $1")
                .bind(customer_id)
                .fetch_optional(&state.db)
                .await
                .ok()
                .flatten();
        let Some((name, email)) = customer else {
            return;
        };
        let mut vars = customer_vars(&name, &email);
        vars.extend([
            ("service_name", service_name),
            ("terminated_at", Utc::now().format("%Y-%m-%d").to_string()),
        ]);
        notify(&state, "Service Terminated", std::slice::from_ref(&email), &vars, None, false).await;
    });
}

/// Welcomes a customer once their email address is verified (CAMOS template "Sign-Up Confirmation").
pub fn spawn_signup_confirmation(state: AppState, customer_id: Uuid) {
    tokio::spawn(async move {
        let customer: Option<(String, String)> =
            sqlx::query_as("SELECT name, email FROM customers WHERE id = $1")
                .bind(customer_id)
                .fetch_optional(&state.db)
                .await
                .ok()
                .flatten();
        let Some((name, email)) = customer else {
            return;
        };
        let mut vars = customer_vars(&name, &email);
        vars.push((
            "login_url",
            format!("{}/login", state.config.storefront_url.trim_end_matches('/')),
        ));
        notify(&state, "Sign-Up Confirmation", std::slice::from_ref(&email), &vars, None, false).await;
    });
}

/// Sends the account verification link (CAMOS template "Email Verification"). Always sent: if the
/// template is missing or switched off, the built-in text is used so sign-ups cannot get stuck.
pub fn spawn_email_verification(state: AppState, to_email: String, to_name: String, verify_link: String) {
    tokio::spawn(async move {
        let body = format!(
            "Hello {},\n\nWelcome to VaultScope!\n\nPlease confirm and verify your email address by clicking the link below:\n{}\n\nImportant: If you don't see our emails in your inbox, please make sure to check your Spam or Junk folder.\n\nIf you did not sign up for a VaultScope account, please safely ignore this email.\n\nBest regards,\nThe VaultScope Team",
            to_name, verify_link
        );
        let mut vars = customer_vars(&to_name, &to_email);
        vars.push(("verification_url", verify_link));
        notify(
            &state,
            "Email Verification",
            std::slice::from_ref(&to_email),
            &vars,
            Some(("Verify your VaultScope email address".to_string(), body)),
            true,
        )
        .await;
    });
}

/// Sends the password reset link (CAMOS template "Password Reset"). Always sent, like the
/// verification email, so a customer can never be locked out by a disabled template.
pub fn spawn_password_reset_email(state: AppState, to_email: String, to_name: String, reset_url: String) {
    tokio::spawn(async move {
        let greeting = if to_name.trim().is_empty() { "there" } else { to_name.trim() };
        let body = format!(
            "Hello {},\n\nSomeone asked to reset the password of your VaultScope account. To choose a new password, open this link within 1 hour:\n{}\n\nIf you did not ask for this, you can ignore this email: your password stays the same.\n\nBest regards,\nThe VaultScope Team",
            greeting, reset_url
        );
        let mut vars = customer_vars(&to_name, &to_email);
        vars.extend([("reset_url", reset_url), ("expires_in", "1 hour".to_string())]);
        notify(
            &state,
            "Password Reset",
            std::slice::from_ref(&to_email),
            &vars,
            Some(("Reset your VaultScope password".to_string(), body)),
            true,
        )
        .await;
    });
}

/// Dispatches a billing email to the customer's primary email and CCs verified secondary billing emails.
pub async fn send_billing_email_with_cc(
    state: &AppState,
    customer_id: Uuid,
    primary_email: &str,
    subject: &str,
    body: &str,
) {
    send_email(state, primary_email, subject, body, None).await;

    let cc_emails: Vec<String> = sqlx::query_scalar(
        "SELECT email FROM customer_billing_emails WHERE customer_id = $1 AND verified = true",
    )
    .bind(customer_id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    for cc_email in cc_emails {
        if !cc_email.eq_ignore_ascii_case(primary_email) {
            send_email(state, &cc_email, subject, body, None).await;
        }
    }
}

/// The amount sentence of the renewal reminder. Under § 19 UStG no VAT may be shown, so the
/// net price is the amount due; otherwise VAT is added at the configured rate, rounded like invoices.
pub fn renewal_amount_line(net_price: rust_decimal::Decimal, policy: &crate::reliablesite_catalog::TaxPolicy) -> String {
    let net = net_price.round_dp(2);
    if policy.small_business_exempt || policy.rate_percent <= rust_decimal::Decimal::ZERO {
        let notice = policy
            .tax_notice
            .clone()
            .unwrap_or_else(|| "Gemäß § 19 UStG wird keine Umsatzsteuer berechnet.".to_string());
        format!("Estimated amount: €{net:.2}\n{notice}")
    } else {
        let rate = policy.rate_percent.normalize();
        let tax = (net * policy.rate_percent / rust_decimal::Decimal::from(100)).round_dp(2);
        format!("Estimated amount: €{:.2} (€{net:.2} net + {rate}% VAT)", net + tax)
    }
}

/// Sends a reminder 7 days before a service renewal / upcoming payment is required.
pub fn spawn_upcoming_payment_7d_notification(
    state: AppState,
    _service_id: Uuid,
    customer_id: Uuid,
    service_name: String,
    net_price: rust_decimal::Decimal,
    due_date: String,
) {
    tokio::spawn(async move {
        let customer_opt: Option<(String, String)> =
            sqlx::query_as("SELECT name, email FROM customers WHERE id = $1")
                .bind(customer_id)
                .fetch_optional(&state.db)
                .await
                .unwrap_or(None);

        let Some((name, email)) = customer_opt else {
            return;
        };

        // Same tax policy the renewal invoice will use (CAMOS Settings > Tax).
        let policy = crate::reliablesite_catalog::load_tax_policy(&state.db, &state.config).await;
        let amount_line = renewal_amount_line(net_price, &policy);
        let billing_url = format!(
            "{}/dashboard/profile/billing",
            state.config.storefront_url.trim_end_matches('/')
        );
        let subject = format!("[VaultScope] Upcoming renewal in 7 days: {}", service_name);
        let body = format!(
            "Hello {},\n\nThis is a reminder that your next payment / renewal for \"{}\" is scheduled in 7 days (on {}).\n\n{}\n\nA renewal invoice will be issued on your renewal date. You can review your subscriptions, invoices, or cancel at period end anytime in your Billing Dashboard:\n{}\n\nBest regards,\nThe VaultScope Billing Team",
            name, service_name, due_date, amount_line, billing_url
        );

        send_billing_email_with_cc(&state, customer_id, &email, &subject, &body).await;
    });
}

struct InvoiceContext {
    customer_id: Uuid,
    name: String,
    email: String,
    invoice_number: String,
    total: rust_decimal::Decimal,
    due_date: chrono::NaiveDate,
    billing_url: String,
}

async fn load_invoice_context(state: &AppState, invoice_id: Uuid) -> Option<InvoiceContext> {
    let row: Option<(String, Option<Uuid>, rust_decimal::Decimal, chrono::NaiveDate)> = sqlx::query_as(
        "SELECT invoice_number, customer_id, total, due_date FROM invoices WHERE id = $1",
    )
    .bind(invoice_id)
    .fetch_optional(&state.db)
    .await
    .unwrap_or(None);
    let (invoice_number, Some(customer_id), total, due_date) = row? else {
        return None;
    };
    let (name, email): (String, String) = sqlx::query_as("SELECT name, email FROM customers WHERE id = $1")
        .bind(customer_id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten()?;
    let billing_url = format!(
        "{}/dashboard/profile/billing",
        state.config.storefront_url.trim_end_matches('/')
    );
    Some(InvoiceContext { customer_id, name, email, invoice_number, total, due_date, billing_url })
}

fn invoice_vars(ctx: &InvoiceContext) -> Vec<(&'static str, String)> {
    let amount = format!("{:.2}", ctx.total);
    let mut vars = customer_vars(&ctx.name, &ctx.email);
    vars.extend([
        ("invoice_id", ctx.invoice_number.clone()),
        ("invoice_number", ctx.invoice_number.clone()),
        ("amount", amount.clone()),
        ("total", amount),
        ("currency", "EUR".to_string()),
        ("due_date", ctx.due_date.to_string()),
        ("invoice_url", ctx.billing_url.clone()),
        ("payment_url", ctx.billing_url.clone()),
    ]);
    vars
}

/// The customer's primary address plus their verified billing CC addresses.
async fn billing_recipients(state: &AppState, customer_id: Uuid, primary: &str) -> Vec<String> {
    let mut out = vec![primary.to_string()];
    let cc: Vec<String> = sqlx::query_scalar(
        "SELECT email FROM customer_billing_emails WHERE customer_id = $1 AND verified = true",
    )
    .bind(customer_id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    for email in cc {
        if !out.iter().any(|o| o.eq_ignore_ascii_case(&email)) {
            out.push(email);
        }
    }
    out
}

/// Sends a notification when a new invoice is generated (CAMOS template "New Invoice").
pub fn spawn_new_invoice_notification(state: AppState, invoice_id: Uuid) {
    tokio::spawn(async move {
        let Some(ctx) = load_invoice_context(&state, invoice_id).await else {
            return;
        };
        let subject = format!("[VaultScope] New Invoice {} (€{:.2})", ctx.invoice_number, ctx.total);
        let body = format!(
            "Hello {},\n\nA new invoice has been issued for your VaultScope account.\n\nInvoice Number: {}\nAmount Due: €{:.2}\nDue Date: {}\n\nPlease pay this invoice online via Stripe (Card, SEPA, Apple Pay, Google Pay, PayPal, Klarna) in your Billing Dashboard:\n{}\n\nBest regards,\nThe VaultScope Billing Team",
            ctx.name, ctx.invoice_number, ctx.total, ctx.due_date, ctx.billing_url
        );
        let recipients = billing_recipients(&state, ctx.customer_id, &ctx.email).await;
        notify(&state, "New Invoice", &recipients, &invoice_vars(&ctx), Some((subject, body)), false).await;
    });
}

/// Sends a payment warning email for a pending invoice approaching its due date
/// (CAMOS template "Invoice Payment awaiting") or an overdue invoice ("Invoice Payment Warning").
pub fn spawn_payment_warning_notification(state: AppState, invoice_id: Uuid, is_overdue: bool) {
    tokio::spawn(async move {
        let Some(ctx) = load_invoice_context(&state, invoice_id).await else {
            return;
        };
        let (subject, body) = if is_overdue {
            (
                format!(
                    "[VaultScope] Payment Overdue Warning: Invoice {} (€{:.2})",
                    ctx.invoice_number, ctx.total
                ),
                format!(
                    "Hello {},\n\nYour VaultScope invoice {} for €{:.2} is now overdue (due date was {}).\n\nPlease settle this invoice as soon as possible to avoid service interruption:\n{}\n\nBest regards,\nThe VaultScope Billing Team",
                    ctx.name, ctx.invoice_number, ctx.total, ctx.due_date, ctx.billing_url
                ),
            )
        } else {
            (
                format!(
                    "[VaultScope] Payment Reminder: Invoice {} due on {}",
                    ctx.invoice_number, ctx.due_date
                ),
                format!(
                    "Hello {},\n\nThis is a friendly reminder that your VaultScope invoice {} for €{:.2} is due on {}.\n\nYou can pay this invoice directly via Stripe in your Billing Dashboard:\n{}\n\nBest regards,\nThe VaultScope Billing Team",
                    ctx.name, ctx.invoice_number, ctx.total, ctx.due_date, ctx.billing_url
                ),
            )
        };
        let template = if is_overdue { "Invoice Payment Warning" } else { "Invoice Payment awaiting" };
        let recipients = billing_recipients(&state, ctx.customer_id, &ctx.email).await;
        notify(&state, template, &recipients, &invoice_vars(&ctx), Some((subject, body)), false).await;
    });
}

/// Sends an email when a card/SEPA payment for an invoice failed (CAMOS template "Invoice Payment Failed").
pub fn spawn_invoice_payment_failed_notification(state: AppState, invoice_id: Uuid) {
    tokio::spawn(async move {
        let Some(ctx) = load_invoice_context(&state, invoice_id).await else {
            return;
        };
        let recipients = billing_recipients(&state, ctx.customer_id, &ctx.email).await;
        notify(&state, "Invoice Payment Failed", &recipients, &invoice_vars(&ctx), None, false).await;
    });
}

/// Sends a confirmation email after an invoice is paid (CAMOS template "Invoice Paid").
pub fn spawn_invoice_paid_notification(state: AppState, invoice_id: Uuid) {
    tokio::spawn(async move {
        let Some(ctx) = load_invoice_context(&state, invoice_id).await else {
            return;
        };

        let has_dedicated: bool = sqlx::query_scalar(
            r#"SELECT EXISTS(
                SELECT 1
                FROM invoice_line_items ili
                JOIN services s ON s.id = ili.service_id
                JOIN products p ON p.id = s.product_id
                WHERE ili.invoice_id = $1
                  AND (p.provider IN ('reliablesite', 'vaultscope_dedicated')
                       OR LOWER(p.category) IN ('dedicated', 'ds', 'bare-metal'))
            )"#,
        )
        .bind(invoice_id)
        .fetch_one(&state.db)
        .await
        .unwrap_or(false);

        let dedicated_note = if has_dedicated {
            "\nPlease note: Dedicated server provisioning regularly takes up to 7 business days after payment succeeds. We will send an email as soon as your server setup and credentials are ready.\n"
        } else {
            ""
        };
        let subject = format!("[VaultScope] Payment Confirmation for Invoice {}", ctx.invoice_number);
        let body = format!(
            "Hello {},\n\nThank you! We have received your payment of €{:.2} for invoice {}.\n{}You can download the PDF receipt anytime from your Billing Dashboard:\n{}\n\nBest regards,\nThe VaultScope Billing Team",
            ctx.name, ctx.total, ctx.invoice_number, dedicated_note, ctx.billing_url
        );
        let recipients = billing_recipients(&state, ctx.customer_id, &ctx.email).await;
        notify(&state, "Invoice Paid", &recipients, &invoice_vars(&ctx), Some((subject, body)), false).await;
    });
}

/// Sends an email notification when an Admin updates a service's order/provisioning state.
pub fn spawn_order_state_updated_notification(
    state: AppState,
    service_id: Uuid,
    order_state: String,
    order_state_note: Option<String>,
) {
    tokio::spawn(async move {
        let row: Option<(Uuid, String, String, String)> = sqlx::query_as(
            "SELECT s.customer_id, s.name, p.provider, p.category FROM services s JOIN products p ON p.id = s.product_id WHERE s.id = $1",
        )
        .bind(service_id)
        .fetch_optional(&state.db)
        .await
        .unwrap_or(None);

        let Some((customer_id, service_name, provider, category)) = row else {
            return;
        };

        let customer_opt: Option<(String, String)> =
            sqlx::query_as("SELECT name, email FROM customers WHERE id = $1")
                .bind(customer_id)
                .fetch_optional(&state.db)
                .await
                .unwrap_or(None);

        let Some((name, email)) = customer_opt else {
            return;
        };

        let is_dedicated = is_dedicated_product(&provider, &category);
        let state_label = match order_state.as_str() {
            "payment_received" => "Payment Received / Order Queued",
            "provisioning" => "Provisioning in Progress",
            "hardware_setup" => "Hardware Setup & OS Installation",
            "active" => "Active / Ready",
            "action_required" => "Action Required",
            "cancelled" => "Cancelled",
            other => other,
        };
        let note_line = order_state_note
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|n| format!("Note: {}\n", n))
            .unwrap_or_default();
        let timeline_line = if is_dedicated && order_state != "active" && order_state != "cancelled" {
            "\nPlease note: Dedicated server provisioning regularly takes up to 7 business days after payment succeeds.\n"
        } else {
            ""
        };
        let base_url = state.config.storefront_url.trim_end_matches('/');
        let target_url = if is_dedicated {
            format!("{}/dashboard/ds/{}", base_url, service_id)
        } else {
            // The page sends every kind of service to its own address.
            format!("{}/dashboard/vps/{}", base_url, service_id)
        };
        let subject = format!("[VaultScope] Order Status Update ({}): {}", state_label, service_name);
        let body = format!(
            "Hello {},\n\nThere is an update on your order \"{}\":\n\nNew Order State: {}\n{}{}\nView your order and service status anytime in your dashboard:\n{}\n\nBest regards,\nThe VaultScope Team",
            name, service_name, state_label, note_line, timeline_line, target_url
        );

        send_billing_email_with_cc(&state, customer_id, &email, &subject, &body).await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reliablesite_catalog::TaxPolicy;
    use rust_decimal::Decimal;
    use std::str::FromStr;

    #[test]
    fn render_template_fills_known_variables_and_escapes_html() {
        let vars = [("name", "A <b>&Co".to_string()), ("ticket_id", "TKT-1".to_string())];
        let html = render_template("<p>Hi {{name}}, #{{ ticket_id }}</p>", &vars, true);
        assert_eq!(html, "<p>Hi A &lt;b&gt;&amp;Co, #TKT-1</p>");
        let subject = render_template("Ticket #{{ticket_id}} Closed", &vars, false);
        assert_eq!(subject, "Ticket #TKT-1 Closed");
    }

    #[test]
    fn render_template_turns_newlines_in_values_into_line_breaks() {
        let vars = [("reply_text", "line one\nline <two>".to_string())];
        assert_eq!(
            render_template("<blockquote>{{reply_text}}</blockquote>", &vars, true),
            "<blockquote>line one<br>line &lt;two&gt;</blockquote>"
        );
    }

    #[test]
    fn html_to_text_keeps_link_targets_and_paragraph_breaks() {
        let html = "<p>Hi Sam,</p><p>Your ticket <strong>#TKT-1</strong> was closed.</p><p><a href=\"https://vaultscope.de/dashboard/support/1?a=1&amp;b=2\">View Ticket</a></p>";
        assert_eq!(
            html_to_text(html),
            "Hi Sam,\n\nYour ticket #TKT-1 was closed.\n\nView Ticket (https://vaultscope.de/dashboard/support/1?a=1&b=2)"
        );
    }

    #[test]
    fn html_to_text_survives_unterminated_tags() {
        assert_eq!(html_to_text("a < b and <br>c"), "a < b and\nc");
    }

    #[test]
    fn render_template_keeps_unknown_and_unterminated_placeholders() {
        let vars = [("a", "1".to_string())];
        assert_eq!(render_template("{{a}} {{missing}} {{open", &vars, false), "1 {{missing}} {{open");
    }

    #[test]
    fn render_template_does_not_expand_values_twice() {
        let vars = [("subject", "{{customer_email}}".to_string()), ("customer_email", "x@y.z".to_string())];
        assert_eq!(render_template("{{subject}}", &vars, false), "{{customer_email}}");
    }

    #[test]
    fn renewal_reminder_shows_no_vat_for_small_business() {
        let line = renewal_amount_line(Decimal::from_str("9.99").unwrap(), &TaxPolicy::default());
        assert!(line.contains("€9.99"));
        assert!(line.contains("§ 19 UStG"));
        assert!(!line.contains("VAT"));
    }

    #[test]
    fn renewal_reminder_adds_configured_vat() {
        let policy = TaxPolicy {
            tax_mode: "exclusive".into(),
            rate_percent: Decimal::from(19),
            small_business_exempt: false,
            tax_notice: None,
            seller_tax_id: None,
        };
        let line = renewal_amount_line(Decimal::from_str("9.99").unwrap(), &policy);
        assert_eq!(line, "Estimated amount: €11.89 (€9.99 net + 19% VAT)");
    }
}
