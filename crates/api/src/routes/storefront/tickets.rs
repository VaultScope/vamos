use std::convert::Infallible;
use axum::extract::{DefaultBodyLimit, Multipart, Path, State};
use axum::response::sse::{Event, Sse};
use axum::Json;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::auth::AuthCustomer;
use crate::error::ApiError;
use crate::openapi::{BinaryFileUpload, ErrorResponse};
use crate::state::AppState;
use crate::validation::{
    validate_required_string, validate_string_length, MAX_SHORT_STRING_LENGTH, MAX_STRING_LENGTH,
};
use vaultscope_db::models::{
    ActorType, Ticket, TicketCategory, TicketMessage, TicketPriority, TicketStatus,
};

pub fn routes() -> OpenApiRouter<AppState> {
    let attachment_router = OpenApiRouter::new()
        .routes(routes!(upload_attachment))
        .layer(DefaultBodyLimit::max(12 * 1024 * 1024));

    OpenApiRouter::new()
        .routes(routes!(list_mine, create_ticket))
        .routes(routes!(get_one))
        .routes(routes!(add_message))
        .routes(routes!(ticket_events))
        .routes(routes!(close_ticket))
        .merge(attachment_router)
}

#[derive(Serialize, sqlx::FromRow, ToSchema)]
pub struct TicketInList {
    #[serde(flatten)]
    #[sqlx(flatten)]
    pub ticket: Ticket,
    /// Whether support wrote last. The state alone doesn't say so.
    pub answered: bool,
}

#[utoipa::path(
    get,
    path = "/",
    tag = "Storefront Support",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "List customer tickets", body = Vec<TicketInList>),
        (status = 401, description = "Unauthorized", body = ErrorResponse)
    )
)]
pub(crate) async fn list_mine(
    auth: AuthCustomer,
    State(state): State<AppState>,
) -> Result<Json<Vec<TicketInList>>, ApiError> {
    let tickets: Vec<TicketInList> = sqlx::query_as(
        "SELECT t.*, COALESCE((SELECT m.author_type = 'staff' FROM ticket_messages m
                                WHERE m.ticket_id = t.id AND NOT m.internal
                                ORDER BY m.created_at DESC LIMIT 1), false) AS answered
           FROM tickets t WHERE t.customer_id = $1 ORDER BY t.updated_at DESC",
    )
    .bind(auth.0.sub)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(tickets))
}

#[derive(Serialize, ToSchema)]
pub struct TicketWithMessages {
    pub ticket: Ticket,
    pub messages: Vec<TicketMessage>,
    /// What support offered, each with the message that explains it.
    pub(crate) offers: Vec<super::ticket_offers::TicketOffer>,
    /// The service the ticket is about, with its product category (as `GET /services/{id}`).
    pub(crate) related_service: Option<crate::routes::storefront::services::StorefrontService>,
}

#[utoipa::path(
    get,
    path = "/{id}",
    tag = "Storefront Support",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Ticket ID")),
    responses(
        (status = 200, description = "Ticket details with public messages and related service", body = TicketWithMessages),
        (status = 404, description = "Ticket not found", body = ErrorResponse)
    )
)]
pub(crate) async fn get_one(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    api_key: Option<axum::Extension<crate::auth::AuthenticatedApiKey>>,
) -> Result<Json<TicketWithMessages>, ApiError> {
    let ticket: Ticket = sqlx::query_as("SELECT * FROM tickets WHERE id = $1 AND customer_id = $2")
        .bind(id)
        .bind(auth.0.sub)
        .fetch_optional(&state.db)
        .await?
        .ok_or(ApiError::NotFound("ticket not found".into()))?;

    let messages: Vec<TicketMessage> = sqlx::query_as(
        "SELECT * FROM ticket_messages WHERE ticket_id = $1 AND internal = false ORDER BY created_at ASC",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await?;

    let service: Option<vaultscope_db::models::Service> = match ticket.related_service_id {
        Some(sid) => sqlx::query_as("SELECT * FROM services WHERE id = $1 AND customer_id = $2")
            .bind(sid)
            .bind(auth.0.sub)
            .fetch_optional(&state.db)
            .await?,
        None => None,
    };
    // Same view as GET /services/{id}, so an API key with only tickets:read can't read OCD
    // settings through a ticket.
    let related_service = match service {
        Some(s) => Some(
            crate::routes::storefront::services::StorefrontService::for_owner(
                &state.db,
                s,
                &auth.0,
                api_key.as_deref(),
            )
            .await?,
        ),
        None => None,
    };

    let offers = super::ticket_offers::offers_of(&state, id).await?;

    Ok(Json(TicketWithMessages { ticket, messages, offers, related_service }))
}

#[derive(Deserialize, ToSchema)]
#[schema(as = StorefrontCreateTicketPayload)]
pub struct CreateTicketPayload {
    pub subject: String,
    pub content: String,
    pub category: TicketCategory,
    pub priority: TicketPriority,
    pub related_service_id: Option<Uuid>,
    pub attachments: Option<serde_json::Value>,
}

#[utoipa::path(
    post,
    path = "/",
    tag = "Storefront Support",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    request_body = CreateTicketPayload,
    responses(
        (status = 200, description = "Created support ticket", body = Ticket),
        (status = 400, description = "Validation error", body = ErrorResponse)
    )
)]
pub(crate) async fn create_ticket(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Json(payload): Json<CreateTicketPayload>,
) -> Result<Json<Ticket>, ApiError> {
    validate_required_string(&payload.subject, "Subject")?;
    validate_string_length(&payload.subject, "Subject", MAX_SHORT_STRING_LENGTH)?;
    validate_required_string(&payload.content, "Content")?;
    validate_string_length(&payload.content, "Content", MAX_STRING_LENGTH)?;

    // Security Check: Customer can only bind tickets to services they own
    if let Some(service_id) = payload.related_service_id {
        let owns_service: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM services WHERE id = $1 AND customer_id = $2"
        )
        .bind(service_id)
        .bind(auth.0.sub)
        .fetch_optional(&state.db)
        .await?;

        if owns_service.is_none() {
            return Err(ApiError::BadRequest("The selected service does not belong to your account".into()));
        }
    }

    // Fetch the default mailbox to associate with this ticket
    let default_mailbox: Option<String> =
        sqlx::query_scalar("SELECT user_name FROM mailboxes WHERE is_default = true LIMIT 1")
            .fetch_optional(&state.db)
            .await
            .unwrap_or(None);
    let mailbox = default_mailbox.unwrap_or_default();

    let initial_attachments =
        crate::media::validate_ticket_attachments(payload.attachments.as_ref())?;
    if initial_attachments
        .as_array()
        .is_some_and(|arr| !arr.is_empty())
    {
        return Err(ApiError::BadRequest(
            "Attachments must be uploaded after creating the ticket.".into(),
        ));
    }

    let ticket_id = Uuid::now_v7();
    let id_str = ticket_id.to_string();
    let ticket_number = format!("TKT-{}", id_str[24..36].to_uppercase());

    let mut tx = state.db.begin().await?;

    let ticket: Ticket = sqlx::query_as(
        "INSERT INTO tickets (id, ticket_number, customer_id, category, subject, status, priority, mailbox, related_service_id, ip)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         RETURNING *"
    )
    .bind(ticket_id)
    .bind(ticket_number)
    .bind(auth.0.sub)
    .bind(payload.category)
    .bind(payload.subject)
    .bind(TicketStatus::Open)
    .bind(payload.priority)
    .bind(&mailbox)
    .bind(payload.related_service_id)
    .bind("127.0.0.1")
    .fetch_one(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO ticket_messages (id, ticket_id, author_id, author_type, content, internal, attachments)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(Uuid::now_v7())
    .bind(ticket_id)
    .bind(auth.0.sub)
    .bind(ActorType::Customer)
    .bind(payload.content)
    .bind(false)
    .bind(initial_attachments)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    crate::activity::by_customer(&state, &auth.0, "support", "ticket_created", &ticket.subject, format!("Opened the ticket \"{}\"", ticket.subject));
    crate::outbound_webhooks::emit(
        &state,
        "ticket.created",
        vaultscope_db::webhooks::WebhookMessage::new(
            format!("New ticket: {}", ticket.subject),
            format!("Priority {:?} · {:?}", ticket.priority, ticket.category).to_lowercase(),
        )
        .field("Customer", &auth.0.email)
        .link(format!("/tickets/{}", ticket.id))
        .severity(match ticket.priority {
            vaultscope_db::models::TicketPriority::Critical | vaultscope_db::models::TicketPriority::High => {
                vaultscope_db::webhooks::Severity::Warning
            }
            _ => vaultscope_db::webhooks::Severity::Info,
        }),
    );

    crate::mailer::spawn_ticket_opened_notification(state.clone(), ticket.id);

    Ok(Json(ticket))
}

#[derive(Deserialize, ToSchema)]
pub struct AddMessagePayload {
    pub content: String,
    pub attachments: Option<serde_json::Value>,
}

#[derive(Serialize, ToSchema)]
#[schema(as = StorefrontAttachmentResponse)]
pub struct AttachmentResponse {
    pub id: Uuid,
    pub filename: String,
    pub url: String,
    pub size: usize,
    pub content_type: String,
}

#[utoipa::path(
    post,
    path = "/{id}/attachments",
    tag = "Storefront Support",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Ticket ID")),
    request_body(content = BinaryFileUpload, content_type = "multipart/form-data"),
    responses(
        (status = 200, description = "Uploaded picture, text file or ZIP archive", body = AttachmentResponse),
        (status = 400, description = "Not a permitted file, or too large", body = ErrorResponse),
        (status = 404, description = "Ticket not found", body = ErrorResponse)
    )
)]
pub(crate) async fn upload_attachment(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    mut multipart: Multipart,
) -> Result<Json<AttachmentResponse>, ApiError> {
    // Verify customer owns this ticket
    let ticket_exists: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM tickets WHERE id = $1 AND customer_id = $2")
            .bind(id)
            .bind(auth.0.sub)
            .fetch_optional(&state.db)
            .await?;

    if ticket_exists.is_none() {
        return Err(ApiError::NotFound("ticket not found".into()));
    }

    if let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| ApiError::BadRequest(e.to_string()))?
    {
        let raw_filename = field.file_name().unwrap_or("image.png");
        let safe_filename: String = raw_filename
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or("image.png")
            .chars()
            .filter(|c| !c.is_control())
            .take(128)
            .collect();
        let safe_filename = if safe_filename.trim().is_empty() {
            "image.png".to_string()
        } else {
            safe_filename
        };
        let content_type = field.content_type().map(|s| s.to_string());

        let data = field
            .bytes()
            .await
            .map_err(|e| ApiError::BadRequest(e.to_string()))?;

        let processed = crate::media::validate_and_save_ticket_file(
            &safe_filename,
            content_type.as_deref(),
            &data,
        )
        .await?;

        sqlx::query(
            r#"INSERT INTO ticket_attachments (id, filename, ticket_id, uploaded_by, uploaded_by_type, is_internal)
               VALUES ($1, $2, $3, $4, $5::actor_type, false)"#,
        )
        .bind(processed.id)
        .bind(&processed.filename)
        .bind(id)
        .bind(auth.0.sub)
        .bind(ActorType::Customer)
        .execute(&state.db)
        .await?;

        return Ok(Json(AttachmentResponse {
            id: processed.id,
            filename: safe_filename,
            url: processed.url,
            size: processed.size,
            content_type: processed.content_type,
        }));
    }

    Err(ApiError::BadRequest("No file uploaded.".into()))
}

#[utoipa::path(
    post,
    path = "/{id}/messages",
    tag = "Storefront Support",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Ticket ID")),
    request_body = AddMessagePayload,
    responses(
        (status = 200, description = "Posted reply message to ticket", body = TicketMessage),
        (status = 400, description = "Neither text nor pictures, or too much of it", body = ErrorResponse),
        (status = 404, description = "Ticket not found", body = ErrorResponse)
    )
)]
pub(crate) async fn add_message(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<AddMessagePayload>,
) -> Result<Json<TicketMessage>, ApiError> {
    let attachments = crate::media::validate_ticket_attachments(payload.attachments.as_ref())?;
    let pictures = attachments.as_array().map_or(0, Vec::len);
    // A picture needs no words.
    if pictures == 0 {
        validate_required_string(&payload.content, "Content")?;
    }
    validate_string_length(&payload.content, "Content", MAX_STRING_LENGTH)?;

    // verify ownership
    let ticket_exists: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM tickets WHERE id = $1 AND customer_id = $2")
            .bind(id)
            .bind(auth.0.sub)
            .fetch_optional(&state.db)
            .await?;

    if ticket_exists.is_none() {
        return Err(ApiError::NotFound("ticket not found".into()));
    }

    let mut tx = state.db.begin().await?;

    if let Some(items) = attachments.as_array() {
        for item in items {
            let fname = item
                .get("url")
                .and_then(|v| v.as_str())
                .and_then(crate::media::extract_ticket_attachment_filename)
                .ok_or_else(|| ApiError::BadRequest("Invalid ticket attachment reference".into()))?;
            let owns_uploaded: bool = sqlx::query_scalar(
                r#"SELECT EXISTS (
                       SELECT 1 FROM ticket_attachments
                       WHERE filename = $1 AND ticket_id = $2 AND is_internal = false
                   )"#,
            )
            .bind(fname)
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
            if !owns_uploaded {
                return Err(ApiError::Forbidden);
            }
        }
    }

    let message: TicketMessage = sqlx::query_as(
        "INSERT INTO ticket_messages (id, ticket_id, author_id, author_type, content, internal, attachments)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING *",
    )
    .bind(Uuid::now_v7())
    .bind(id)
    .bind(auth.0.sub)
    .bind(ActorType::Customer)
    .bind(&payload.content)
    .bind(false)
    .bind(attachments)
    .fetch_one(&mut *tx)
    .await?;

    // Update ticket status and updated_at
    sqlx::query("UPDATE tickets SET status = $1, updated_at = NOW() WHERE id = $2")
        .bind(TicketStatus::Open)
        .bind(id)
        .execute(&mut *tx)
        .await?;

    tx.commit().await?;

    // Broadcast new message in real-time
    let _ = state.ticket_bus.send(crate::state::TicketEvent {
        ticket_id: id,
        message: message.clone(),
    });

    // Notify support staff via email and webhooks
    let said = match (payload.content.trim().is_empty(), pictures) {
        (false, _) => payload.content,
        (true, 1) => "(1 attachment)".to_string(),
        (true, n) => format!("({n} attachments)"),
    };
    crate::mailer::spawn_customer_reply_notification(state.clone(), id, said);
    {
        let (state, who) = (state.clone(), auth.0.clone());
        tokio::spawn(async move {
            let (pool, email) = (state.db.clone(), who.email.clone());
            let subject: Option<String> = sqlx::query_scalar("SELECT subject FROM tickets WHERE id = $1")
                .bind(id)
                .fetch_optional(&pool)
                .await
                .ok()
                .flatten();
            let subject = subject.unwrap_or_else(|| "ticket".into());
            crate::activity::by_customer(&state, &who, "support", "ticket_replied", &subject, format!("Replied to the ticket \"{subject}\""));
            let msg = vaultscope_db::webhooks::WebhookMessage::new(
                format!("Reply on: {subject}"),
                format!("{email} replied."),
            )
            .link(format!("/tickets/{id}"));
            vaultscope_db::webhooks::enqueue_logged(&pool, "ticket.customer_reply", msg).await;
        });
    }

    Ok(Json(message))
}

#[utoipa::path(
    get,
    path = "/{id}/events",
    tag = "Storefront Support",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Ticket ID")),
    responses(
        (status = 200, description = "Server-Sent Events stream of public ticket replies", content_type = "text/event-stream", body = String),
        (status = 404, description = "Ticket not found", body = ErrorResponse)
    )
)]
pub(crate) async fn ticket_events(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Sse<impl tokio_stream::Stream<Item = Result<Event, Infallible>>>, ApiError> {
    // Verify customer owns this ticket
    let ticket_exists: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM tickets WHERE id = $1 AND customer_id = $2")
            .bind(id)
            .bind(auth.0.sub)
            .fetch_optional(&state.db)
            .await?;

    if ticket_exists.is_none() {
        return Err(ApiError::NotFound("ticket not found".into()));
    }

    Ok(crate::ticket_stream::listen(state, auth.0, id, false))
}

#[utoipa::path(
    post,
    path = "/{id}/close",
    tag = "Storefront Support",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Ticket ID")),
    responses(
        (status = 200, description = "The ticket is closed. A new message opens it again.", body = Ticket),
        (status = 404, description = "Ticket not found", body = ErrorResponse)
    )
)]
pub(crate) async fn close_ticket(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Ticket>, ApiError> {
    // Closing one that is closed already changes nothing, so its date stays.
    let closed: Option<Ticket> = sqlx::query_as(
        "UPDATE tickets SET status = $1, updated_at = NOW()
         WHERE id = $2 AND customer_id = $3 AND status <> $1 RETURNING *",
    )
    .bind(TicketStatus::Closed)
    .bind(id)
    .bind(auth.0.sub)
    .fetch_optional(&state.db)
    .await?;
    if let Some(ticket) = closed {
        crate::activity::by_customer(&state, &auth.0, "support", "ticket_closed", &ticket.subject, format!("Closed the ticket \"{}\"", ticket.subject));
        return Ok(Json(ticket));
    }
    sqlx::query_as("SELECT * FROM tickets WHERE id = $1 AND customer_id = $2")
        .bind(id)
        .bind(auth.0.sub)
        .fetch_optional(&state.db)
        .await?
        .map(Json)
        .ok_or_else(|| ApiError::NotFound("ticket not found".into()))
}
