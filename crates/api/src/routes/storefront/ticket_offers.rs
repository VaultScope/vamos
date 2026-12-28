//! What support offers in a ticket, and what the customer says to it.

use axum::extract::{Path, State};
use axum::Json;
use chrono::{DateTime, Utc};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::auth::AuthCustomer;
use crate::error::ApiError;
use crate::openapi::ErrorResponse;
use crate::state::{AppState, TicketEvent};
use vaultscope_db::models::{TicketMessage, TicketStatus};

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(decide))
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow, ToSchema)]
pub(crate) struct TicketOffer {
    pub id: Uuid,
    pub ticket_id: Uuid,
    /// The message that explains it.
    pub message_id: Uuid,
    pub title: String,
    /// Due once, never monthly. All `0.00` if it costs nothing.
    #[schema(value_type = String)]
    pub net: Decimal,
    #[schema(value_type = String)]
    pub tax_rate: Decimal,
    #[schema(value_type = String)]
    pub tax: Decimal,
    #[schema(value_type = String)]
    pub total: Decimal,
    pub valid_until: DateTime<Utc>,
    /// `open`, `accepted`, `declined` or `withdrawn`. An open one can't be accepted after `valid_until`.
    pub state: String,
    pub decided_at: Option<DateTime<Utc>>,
    /// The invoice that came with accepting it.
    pub invoice_id: Option<Uuid>,
}

const COLUMNS: &str = "id, ticket_id, message_id, title, net, tax_rate, tax, total, valid_until, state, decided_at, invoice_id";

pub(crate) async fn offers_of(state: &AppState, ticket: Uuid) -> Result<Vec<TicketOffer>, ApiError> {
    Ok(sqlx::query_as(&format!("SELECT {COLUMNS} FROM ticket_offers WHERE ticket_id = $1 ORDER BY created_at"))
        .bind(ticket)
        .fetch_all(&state.db)
        .await?)
}

/// Sends the message of an offer to everybody who has the ticket open, so that they load the offer again.
pub(crate) async fn tell(state: &AppState, offer: &TicketOffer) {
    let message: Result<TicketMessage, _> = sqlx::query_as("SELECT * FROM ticket_messages WHERE id = $1").bind(offer.message_id).fetch_one(&state.db).await;
    if let Ok(message) = message {
        let _ = state.ticket_bus.send(TicketEvent { ticket_id: offer.ticket_id, message });
    }
}

#[derive(Debug, Deserialize, ToSchema)]
pub(crate) struct Decision {
    accept: bool,
    /// What the customer saw as the total. Accepting fails if it is another one.
    #[schema(value_type = Option<String>)]
    total: Option<Decimal>,
}

/// Accept or decline an offer
///
/// Accepting one that costs something creates an invoice, due in 14 days.
#[utoipa::path(
    post,
    path = "/{id}/offers/{offer}",
    tag = "Storefront Support",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Ticket ID"), ("offer" = Uuid, Path, description = "Offer ID")),
    request_body = Decision,
    responses(
        (status = 200, description = "The offer as it stands now", body = TicketOffer),
        (status = 400, description = "Too late, or decided already", body = ErrorResponse),
        (status = 404, description = "No such offer", body = ErrorResponse)
    )
)]
pub(crate) async fn decide(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path((id, offer)): Path<(Uuid, Uuid)>,
    Json(said): Json<Decision>,
) -> Result<Json<TicketOffer>, ApiError> {
    let mut tx = state.db.begin().await?;
    let found: TicketOffer = sqlx::query_as(
        "SELECT o.* FROM ticket_offers o JOIN tickets t ON t.id = o.ticket_id
         WHERE o.id = $1 AND o.ticket_id = $2 AND t.customer_id = $3 FOR UPDATE OF o",
    )
    .bind(offer)
    .bind(id)
    .bind(auth.0.sub)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::NotFound("This offer doesn't exist.".into()))?;
    if found.state != "open" {
        return Err(ApiError::BadRequest("This offer was already decided or withdrawn.".into()));
    }
    let costs = found.total > Decimal::ZERO;
    let mut invoice = None;
    if said.accept {
        if found.valid_until <= Utc::now() {
            return Err(ApiError::BadRequest("This offer has expired. Reply to the ticket and we'll make you a new one.".into()));
        }
        if costs && said.total != Some(found.total) {
            return Err(ApiError::BadRequest("The price of this offer is a different one. Load the page again.".into()));
        }
        if costs {
            invoice = Some(bill(&mut tx, auth.0.sub, &found).await?);
        }
    }
    let now: TicketOffer = sqlx::query_as(&format!(
        "UPDATE ticket_offers SET state = $2, decided_at = now(), invoice_id = $3 WHERE id = $1 RETURNING {COLUMNS}"
    ))
    .bind(offer)
    .bind(if said.accept { "accepted" } else { "declined" })
    .bind(invoice)
    .fetch_one(&mut *tx)
    .await?;
    // Now it is support's turn, also if the ticket was closed in the meantime.
    sqlx::query("UPDATE tickets SET status = $1, updated_at = now() WHERE id = $2").bind(TicketStatus::Open).bind(id).execute(&mut *tx).await?;
    tx.commit().await?;

    if let Some(invoice) = invoice {
        crate::mailer::spawn_new_invoice_notification(state.clone(), invoice);
    }
    let (action, did) = if said.accept { ("ticket_offer_accepted", "Accepted") } else { ("ticket_offer_declined", "Declined") };
    let price = if costs { format!(" for {} EUR", now.total) } else { String::new() };
    let detail = format!("{did} the offer \"{}\"{price}", now.title);
    crate::activity::by_customer(&state, &auth.0, "support", action, &now.title, &detail);
    crate::mailer::spawn_customer_reply_notification(state.clone(), id, detail.clone());
    let message = vaultscope_db::webhooks::WebhookMessage::new(format!("{did}: {}", now.title), format!("{}: {detail}.", auth.0.email)).link(format!("/tickets/{id}"));
    vaultscope_db::webhooks::enqueue_logged(&state.db, "ticket.customer_reply", message).await;
    tell(&state, &now).await;
    Ok(Json(now))
}

/// The invoice names no service: paying it must not renew or set up anything.
async fn bill(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>, customer: Uuid, offer: &TicketOffer) -> Result<Uuid, ApiError> {
    let id = Uuid::now_v7();
    let seq: i64 = sqlx::query_scalar("SELECT nextval('invoice_number_seq')").fetch_one(&mut **tx).await?;
    let ticket: String = sqlx::query_scalar("SELECT ticket_number FROM tickets WHERE id = $1").bind(offer.ticket_id).fetch_one(&mut **tx).await?;
    let today = Utc::now();
    sqlx::query(
        "INSERT INTO invoices (id, invoice_number, customer_id, status, subtotal, tax_rate, tax_amount, total, issue_date, due_date, notes)
         VALUES ($1, $2, $3, 'pending', $4, $5, $6, $7, $8, $8 + 14, $9)",
    )
    .bind(id)
    .bind(format!("INV-{}-{:06}", today.format("%Y%m"), seq))
    .bind(customer)
    .bind(offer.net)
    .bind(offer.tax_rate)
    .bind(offer.tax)
    .bind(offer.total)
    .bind(today.date_naive())
    .bind(format!("Agreed in ticket {ticket}"))
    .execute(&mut **tx)
    .await?;
    vaultscope_db::billing::keep_address(&mut **tx, id).await?;
    sqlx::query("INSERT INTO invoice_line_items (id, invoice_id, description, quantity, unit_price, total, sort_order) VALUES ($1, $2, $3, 1, $4, $4, 0)")
        .bind(Uuid::now_v7())
        .bind(id)
        .bind(&offer.title)
        .bind(offer.net)
        .execute(&mut **tx)
        .await?;
    Ok(id)
}
