use std::convert::Infallible;
use axum::extract::{DefaultBodyLimit, Multipart, Path, Query, State};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::Json;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::auth::AuthAdmin;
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
    OpenApiRouter::new()
        .routes(routes!(list, create))
        .routes(routes!(get_one, update))
        .routes(routes!(list_messages, create_message))
        .merge(
            OpenApiRouter::new()
                .routes(routes!(upload_attachment))
                .layer(DefaultBodyLimit::max(12 * 1024 * 1024)),
        )
        .routes(routes!(ticket_events))
}

#[derive(Deserialize, IntoParams)]
pub(crate) struct ListParams {
    customer_id: Option<Uuid>,
    status: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

#[utoipa::path(
    get,
    path = "/",
    tag = "Admin Tickets",
    security(("bearer_auth" = [])),
    params(ListParams),
    responses((status = 200, description = "List support tickets", body = Vec<Ticket>))
)]
pub(crate) async fn list(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Query(params): Query<ListParams>,
) -> Result<Json<Vec<Ticket>>, ApiError> {
    crate::require_permission!(auth, state, "tickets.view");
    let limit = params.limit.unwrap_or(50).clamp(1, 500);
    let offset = params.offset.unwrap_or(0).max(0);

    let tickets: Vec<Ticket> = match (params.customer_id, &params.status) {
        (Some(cid), Some(status)) => sqlx::query_as(
            "SELECT * FROM tickets WHERE customer_id = $1 AND status = $2::ticket_status ORDER BY created_at DESC LIMIT $3 OFFSET $4"
        )
        .bind(cid)
        .bind(status)
        .bind(limit)
        .bind(offset)
        .fetch_all(&state.db)
        .await?,
        (Some(cid), None) => sqlx::query_as(
            "SELECT * FROM tickets WHERE customer_id = $1 ORDER BY created_at DESC LIMIT $2 OFFSET $3"
        )
        .bind(cid)
        .bind(limit)
        .bind(offset)
        .fetch_all(&state.db)
        .await?,
        (None, Some(status)) => sqlx::query_as(
            "SELECT * FROM tickets WHERE status = $1::ticket_status ORDER BY created_at DESC LIMIT $2 OFFSET $3"
        )
        .bind(status)
        .bind(limit)
        .bind(offset)
        .fetch_all(&state.db)
        .await?,
        (None, None) => sqlx::query_as(
            "SELECT * FROM tickets ORDER BY created_at DESC LIMIT $1 OFFSET $2"
        )
        .bind(limit)
        .bind(offset)
        .fetch_all(&state.db)
        .await?,
    };

    Ok(Json(tickets))
}

#[utoipa::path(
    get,
    path = "/{id}",
    tag = "Admin Tickets",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Ticket ID")),
    responses(
        (status = 200, description = "Ticket details", body = Ticket),
        (status = 404, description = "Ticket not found", body = ErrorResponse)
    )
)]
pub(crate) async fn get_one(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Ticket>, ApiError> {
    crate::require_permission!(auth, state, "tickets.view");
    let ticket: Ticket = sqlx::query_as("SELECT * FROM tickets WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or(ApiError::NotFound("ticket not found".into()))?;
    Ok(Json(ticket))
}

#[derive(Deserialize, ToSchema)]
#[schema(as = AdminCreateTicket)]
pub(crate) struct CreateTicket {
    customer_id: Uuid,
    category: TicketCategory,
    subject: String,
    priority: TicketPriority,
    assignee_id: Option<Uuid>,
    mailbox: String,
    related_service_id: Option<Uuid>,
    ip: Option<String>,
    #[serde(default)]
    attachments: Option<serde_json::Value>,
}

#[utoipa::path(
    post,
    path = "/",
    tag = "Admin Tickets",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    request_body = CreateTicket,
    responses(
        (status = 200, description = "Ticket created", body = Ticket),
        (status = 400, description = "Invalid input", body = ErrorResponse)
    )
)]
pub(crate) async fn create(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Json(payload): Json<CreateTicket>,
) -> Result<Json<Ticket>, ApiError> {
    crate::require_permission!(auth, state, "tickets.reply");
    // Validate inputs
    validate_required_string(&payload.subject, "Subject")?;
    validate_string_length(&payload.subject, "Subject", MAX_SHORT_STRING_LENGTH)?;
    if payload.attachments.is_some() {
        crate::media::validate_ticket_attachments(payload.attachments.as_ref())?;
    }

    let mut suffix = [0u8; 6];
    rand::rngs::OsRng.fill_bytes(&mut suffix);
    let ticket_number = format!("TKT-{}", hex::encode_upper(suffix));

    let ticket: Ticket = sqlx::query_as(
        r#"INSERT INTO tickets (ticket_number, customer_id, category, subject, priority, assignee_id, mailbox, related_service_id, ip)
           VALUES ($1, $2, $3::ticket_category, $4, $5::ticket_priority, $6, $7, $8, $9)
           RETURNING *"#
    )
    .bind(&ticket_number)
    .bind(payload.customer_id)
    .bind(payload.category)
    .bind(&payload.subject)
    .bind(payload.priority)
    .bind(payload.assignee_id)
    .bind(&payload.mailbox)
    .bind(payload.related_service_id)
    .bind(payload.ip.unwrap_or_default())
    .fetch_one(&state.db)
    .await?;

    crate::mailer::spawn_ticket_opened_notification(state.clone(), ticket.id);

    Ok(Json(ticket))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct UpdateTicket {
    subject: Option<String>,
    status: Option<TicketStatus>,
    priority: Option<TicketPriority>,
    assignee_id: Option<Uuid>,
    /// Omit to keep the linked service; `null` unlinks it.
    #[serde(default, deserialize_with = "present")]
    #[schema(value_type = Option<Uuid>, nullable)]
    related_service_id: Option<Option<Uuid>>,
}

/// Tells a field sent as `null` (Some(None)) apart from one left out (None).
fn present<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

#[utoipa::path(
    put,
    path = "/{id}",
    tag = "Admin Tickets",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Ticket ID")),
    request_body = UpdateTicket,
    responses(
        (status = 200, description = "Ticket updated", body = Ticket),
        (status = 404, description = "Ticket not found", body = ErrorResponse)
    )
)]
pub(crate) async fn update(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<UpdateTicket>,
) -> Result<Json<Ticket>, ApiError> {
    crate::require_permission!(auth, state, "tickets.reply");
    // Only a change *to* closed notifies the customer, not re-saving an already closed ticket.
    let closing = matches!(payload.status, Some(TicketStatus::Closed));
    let was_closed = if closing {
        sqlx::query_scalar::<_, TicketStatus>("SELECT status FROM tickets WHERE id = $1")
            .bind(id)
            .fetch_optional(&state.db)
            .await?
            == Some(TicketStatus::Closed)
    } else {
        false
    };
    let ticket: Ticket = sqlx::query_as(
        r#"UPDATE tickets
           SET subject = COALESCE($1, subject),
               status = COALESCE($2::ticket_status, status),
               priority = COALESCE($3::ticket_priority, priority),
               assignee_id = COALESCE($4, assignee_id),
               related_service_id = CASE WHEN $7 THEN $5 ELSE related_service_id END,
               updated_at = now()
           WHERE id = $6
           RETURNING *"#,
    )
    .bind(payload.subject)
    .bind(payload.status)
    .bind(payload.priority)
    .bind(payload.assignee_id)
    .bind(payload.related_service_id.flatten())
    .bind(id)
    .bind(payload.related_service_id.is_some())
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound("ticket not found".into()))?;

    if closing && !was_closed {
        crate::mailer::spawn_ticket_closed_notification(state.clone(), ticket.id);
    }

    Ok(Json(ticket))
}

#[utoipa::path(
    get,
    path = "/{id}/messages",
    tag = "Admin Tickets",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Ticket ID")),
    responses((status = 200, description = "List ticket messages", body = Vec<TicketMessage>))
)]
pub(crate) async fn list_messages(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(ticket_id): Path<Uuid>,
) -> Result<Json<Vec<TicketMessage>>, ApiError> {
    crate::require_permission!(auth, state, "tickets.view");
    let messages: Vec<TicketMessage> = sqlx::query_as(
        "SELECT * FROM ticket_messages WHERE ticket_id = $1 ORDER BY created_at ASC",
    )
    .bind(ticket_id)
    .fetch_all(&state.db)
    .await?;

    Ok(Json(messages))
}

#[derive(Deserialize, ToSchema)]
#[schema(as = AdminCreateTicketMessage)]
pub(crate) struct CreateTicketMessage {
    #[serde(default)]
    #[allow(dead_code)]
    author_id: Option<Uuid>,
    #[serde(default)]
    #[allow(dead_code)]
    author_type: Option<ActorType>,
    content: String,
    internal: Option<bool>,
    attachments: Option<serde_json::Value>,
}

#[derive(Serialize, ToSchema)]
#[schema(as = AdminAttachmentResponse)]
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
    tag = "Admin Tickets",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Ticket ID")),
    request_body(content = BinaryFileUpload, content_type = "multipart/form-data"),
    responses(
        (status = 200, description = "Uploaded image attachment", body = AttachmentResponse),
        (status = 400, description = "Invalid image upload", body = ErrorResponse),
        (status = 404, description = "Ticket not found", body = ErrorResponse)
    )
)]
pub(crate) async fn upload_attachment(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    mut multipart: Multipart,
) -> Result<Json<AttachmentResponse>, ApiError> {
    crate::require_permission!(auth, state, "tickets.reply");

    let ticket_exists: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM tickets WHERE id = $1")
            .bind(id)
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

        let processed = crate::media::validate_and_save_ticket_attachment(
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
        .bind(ActorType::Staff)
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
    tag = "Admin Tickets",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Ticket ID")),
    request_body = CreateTicketMessage,
    responses(
        (status = 200, description = "Ticket message posted", body = TicketMessage),
        (status = 400, description = "Invalid message content", body = ErrorResponse),
        (status = 404, description = "Ticket not found", body = ErrorResponse)
    )
)]
pub(crate) async fn create_message(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(ticket_id): Path<Uuid>,
    Json(payload): Json<CreateTicketMessage>,
) -> Result<Json<TicketMessage>, ApiError> {
    crate::require_permission!(auth, state, "tickets.reply");
    // Validate inputs
    validate_required_string(&payload.content, "Content")?;
    validate_string_length(&payload.content, "Content", MAX_STRING_LENGTH)?;
    let attachments = crate::media::validate_ticket_attachments(payload.attachments.as_ref())?;

    let ticket_exists: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM tickets WHERE id = $1")
            .bind(ticket_id)
            .fetch_optional(&state.db)
            .await?;
    if ticket_exists.is_none() {
        return Err(ApiError::NotFound("ticket not found".into()));
    }

    let is_internal = payload.internal.unwrap_or(false);
    let mut tx = state.db.begin().await?;

    if is_internal {
        if let Some(items) = attachments.as_array() {
            let internal_filenames: Vec<String> = items
                .iter()
                .filter_map(|item| {
                    item.get("url")
                        .and_then(|v| v.as_str())
                        .and_then(crate::media::extract_ticket_attachment_filename)
                        .map(str::to_string)
                })
                .collect();
            if !internal_filenames.is_empty() {
                sqlx::query(
                    r#"UPDATE ticket_attachments ta
                       SET is_internal = true
                       WHERE ta.ticket_id = $1
                         AND ta.filename = ANY($2)
                         AND NOT EXISTS (
                             SELECT 1
                             FROM ticket_messages tm
                             CROSS JOIN LATERAL jsonb_array_elements(
                                 CASE
                                     WHEN jsonb_typeof(tm.attachments) = 'array' THEN tm.attachments
                                     ELSE '[]'::jsonb
                                 END
                             ) AS att
                             WHERE tm.ticket_id = $1
                               AND tm.internal = false
                               AND substring((att->>'url') FROM '([^/]+)$') = ta.filename
                         )"#,
                )
                .bind(ticket_id)
                .bind(&internal_filenames)
                .execute(&mut *tx)
                .await?;
            }
        }
    }

    // Always bind server-authenticated staff identity; ignore any client-supplied author_id/author_type
    let message: TicketMessage = sqlx::query_as(
        r#"INSERT INTO ticket_messages (ticket_id, author_id, author_type, content, internal, attachments)
           VALUES ($1, $2, $3::actor_type, $4, $5, $6)
           RETURNING *"#,
    )
    .bind(ticket_id)
    .bind(auth.0.sub)
    .bind(ActorType::Staff)
    .bind(&payload.content)
    .bind(is_internal)
    .bind(attachments)
    .fetch_one(&mut *tx)
    .await?;

    sqlx::query("UPDATE tickets SET updated_at = now() WHERE id = $1")
        .bind(ticket_id)
        .execute(&mut *tx)
        .await?;

    tx.commit().await?;

    // Broadcast message in real-time
    let _ = state.ticket_bus.send(crate::state::TicketEvent {
        ticket_id,
        message: message.clone(),
    });

    // If message is not internal, notify customer via email
    if !payload.internal.unwrap_or(false) {
        crate::mailer::spawn_staff_reply_notification(state.clone(), ticket_id, payload.content);
    }

    Ok(Json(message))
}

#[utoipa::path(
    get,
    path = "/{id}/events",
    tag = "Admin Tickets",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Ticket ID")),
    responses(
        (status = 200, description = "Server-Sent Events stream of real-time ticket messages", content_type = "text/event-stream", body = String),
        (status = 404, description = "Ticket not found", body = ErrorResponse)
    )
)]
pub(crate) async fn ticket_events(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Sse<impl tokio_stream::Stream<Item = Result<Event, Infallible>>>, ApiError> {
    crate::require_permission!(auth, state, "tickets.view");

    let ticket_exists: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM tickets WHERE id = $1")
            .bind(id)
            .fetch_optional(&state.db)
            .await?;

    if ticket_exists.is_none() {
        return Err(ApiError::NotFound("ticket not found".into()));
    }

    let rx = state.ticket_bus.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(move |item| match item {
        Ok(event) => {
            // Admin can see all messages for this ticket (including internal notes)
            if event.ticket_id == id {
                match serde_json::to_string(&event.message) {
                    Ok(data) => Some(Ok(Event::default().event("message").data(data))),
                    Err(_) => None,
                }
            } else {
                None
            }
        }
        Err(_) => None,
    });

    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}
