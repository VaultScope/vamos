//! Offers in a ticket: work at a price, or a question the customer answers with one click.

use axum::extract::{Path, State};
use axum::Json;
use chrono::{Duration, Utc};
use rust_decimal::Decimal;
use serde::Deserialize;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::auth::AuthAdmin;
use crate::error::ApiError;
use crate::openapi::ErrorResponse;
use crate::routes::storefront::ticket_offers::{offers_of, tell, TicketOffer};
use crate::state::AppState;
use crate::validation::{validate_required_string, validate_string_length, MAX_SHORT_STRING_LENGTH, MAX_STRING_LENGTH};
use vaultscope_db::models::{ActorType, TicketStatus};

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(list, create)).routes(routes!(withdraw))
}

const MOST: i64 = 10_000;

#[derive(Debug, Deserialize, ToSchema)]
pub(crate) struct NewOffer {
    /// Goes on the invoice as it is.
    title: String,
    /// The message that explains it.
    text: String,
    /// Without tax, due once. Leave it out if it costs nothing.
    #[schema(value_type = Option<String>)]
    net: Option<Decimal>,
    /// 1 to 90, 14 if left out.
    valid_days: Option<i64>,
}

#[utoipa::path(
    get,
    path = "/{id}/offers",
    tag = "Admin Tickets",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Ticket ID")),
    responses((status = 200, description = "The offers in this ticket, the oldest first", body = [TicketOffer]))
)]
pub(crate) async fn list(auth: AuthAdmin, State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<Json<Vec<TicketOffer>>, ApiError> {
    crate::require_permission!(auth, state, "tickets.view");
    Ok(Json(offers_of(&state, id).await?))
}

#[utoipa::path(
    post,
    path = "/{id}/offers",
    tag = "Admin Tickets",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Ticket ID")),
    request_body = NewOffer,
    responses(
        (status = 200, description = "Sent to the customer", body = TicketOffer),
        (status = 400, description = "Invalid input", body = ErrorResponse),
        (status = 404, description = "Ticket not found", body = ErrorResponse)
    )
)]
pub(crate) async fn create(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(new): Json<NewOffer>,
) -> Result<Json<TicketOffer>, ApiError> {
    crate::require_permission!(auth, state, "tickets.reply");
    let title = new.title.trim();
    let text = new.text.trim();
    validate_required_string(title, "Title")?;
    validate_string_length(title, "Title", MAX_SHORT_STRING_LENGTH)?;
    validate_required_string(text, "Text")?;
    validate_string_length(text, "Text", MAX_STRING_LENGTH)?;
    let net = new.net.unwrap_or_default().round_dp(2);
    if net < Decimal::ZERO || net > Decimal::from(MOST) {
        return Err(ApiError::BadRequest(format!("The price must be between 0 and {MOST} EUR.")));
    }
    let days = new.valid_days.unwrap_or(14);
    if !(1..=90).contains(&days) {
        return Err(ApiError::BadRequest("An offer is valid for 1 to 90 days.".into()));
    }
    let rate = if net > Decimal::ZERO {
        // Accepting it makes an invoice.
        crate::require_permission!(auth, state, "invoices.create");
        crate::reliablesite_catalog::load_tax_policy(&state.db, &state.config).await.rate_percent
    } else {
        Decimal::ZERO
    };
    let (net, tax, total, _) = crate::routes::storefront::orders::compute_order_totals_with_rate(net, rate);

    let mut tx = state.db.begin().await?;
    let known = sqlx::query("UPDATE tickets SET status = $1, updated_at = now() WHERE id = $2").bind(TicketStatus::WaitingCustomer).bind(id).execute(&mut *tx).await?;
    if known.rows_affected() == 0 {
        return Err(ApiError::NotFound("ticket not found".into()));
    }
    let message = Uuid::now_v7();
    sqlx::query("INSERT INTO ticket_messages (id, ticket_id, author_id, author_type, content, internal) VALUES ($1, $2, $3, $4, $5, false)")
        .bind(message)
        .bind(id)
        .bind(auth.0.sub)
        .bind(ActorType::Staff)
        .bind(text)
        .execute(&mut *tx)
        .await?;
    let offer: TicketOffer = sqlx::query_as(
        "INSERT INTO ticket_offers (id, ticket_id, message_id, title, net, tax_rate, tax, total, valid_until)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING *",
    )
    .bind(Uuid::now_v7())
    .bind(id)
    .bind(message)
    .bind(title)
    .bind(net)
    .bind(rate)
    .bind(tax)
    .bind(total)
    .bind(Utc::now() + Duration::days(days))
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;

    let price = if total > Decimal::ZERO { format!(" for {total} EUR") } else { String::new() };
    crate::activity::spawn_record(state.db.clone(), Some(auth.0.sub), ActorType::Staff, auth.0.email.clone(), "support".into(), "ticket_offer_sent".into(), id.to_string(), format!("Offered \"{title}\"{price}"));
    crate::mailer::spawn_staff_reply_notification(state.clone(), id, format!("{text}\n\n{title}{price}. You can accept or decline this in the ticket until {}.", offer.valid_until.format("%-d %B %Y")));
    tell(&state, &offer).await;
    Ok(Json(offer))
}

#[utoipa::path(
    post,
    path = "/{id}/offers/{offer}/withdraw",
    tag = "Admin Tickets",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Ticket ID"), ("offer" = Uuid, Path, description = "Offer ID")),
    responses(
        (status = 200, description = "The customer can't accept it any more", body = TicketOffer),
        (status = 400, description = "Not open", body = ErrorResponse)
    )
)]
pub(crate) async fn withdraw(auth: AuthAdmin, State(state): State<AppState>, Path((id, offer)): Path<(Uuid, Uuid)>) -> Result<Json<TicketOffer>, ApiError> {
    crate::require_permission!(auth, state, "tickets.reply");
    let offer: TicketOffer = sqlx::query_as("UPDATE ticket_offers SET state = 'withdrawn', decided_at = now() WHERE id = $1 AND ticket_id = $2 AND state = 'open' RETURNING *")
        .bind(offer)
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::BadRequest("The customer has already decided, or the offer was withdrawn.".into()))?;
    crate::activity::spawn_record(state.db.clone(), Some(auth.0.sub), ActorType::Staff, auth.0.email.clone(), "support".into(), "ticket_offer_withdrawn".into(), id.to_string(), format!("Withdrew the offer \"{}\"", offer.title));
    tell(&state, &offer).await;
    Ok(Json(offer))
}
