//! Handing a service over to another account. The owner makes a code and passes it on; whoever enters
//! it sees what they take over and at what price, and agrees to it.
//!
//! Only the service changes hands. Invoices stay with whoever they were made for, and what ties the
//! service to the old account (shared access, backups to a storage, own domains) has to end first.

use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use rand::RngCore;
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;
use vaultscope_db::models::{ActorType, CouponDiscountType};

use super::ocd_guests::panel_account;
use crate::activity::{by_customer, record};
use crate::auth::AuthCustomer;
use crate::error::ApiError;
use crate::openapi::{ErrorResponse, OkResponse};
use crate::state::AppState;

const VALID_DAYS: i64 = 7;
const WRONG_PASSWORDS_AN_HOUR: i64 = 10;
/// The code has 80 bits, so this is only against noise.
const WRONG_CODES_AN_HOUR: i64 = 30;

/// Below `/services`.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(get_transfer, start_transfer, end_transfer))
}

/// Below `/transfers`.
pub fn receiving() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(look_at_transfer)).routes(routes!(accept_transfer))
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct TransferState {
    /// Until when the code that was made can be used. Empty if there is none.
    expires_at: Option<DateTime<Utc>>,
    /// What has to be settled first: `status`, `cancelled`, `trial`, `invoice`, `job`, `guests`, `domains`, `backups`, `forwarding` or `firewall`.
    blockers: Vec<String>,
    /// There are encrypted backups of this server in one of your storages. Their password is gone from your account afterwards.
    backup_password: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
pub(crate) struct StartTransfer {
    /// The password of the account.
    password: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct TransferCode {
    /// Shown only once.
    code: String,
    expires_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub(crate) struct UsedCode {
    code: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub(crate) struct AcceptTransfer {
    code: String,
    /// The price that was shown. Taking it over fails if it is another one.
    #[schema(value_type = String)]
    total: Decimal,
    /// The person agreed to the terms and to pay from now on.
    agreed: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct OfferedService {
    name: String,
    plan: String,
    category: String,
    /// The address of the current owner, shortened.
    owner: String,
    /// What the next invoice comes to, with tax.
    #[schema(value_type = String)]
    total: Decimal,
    /// Without the discount that is left, and with tax. Empty if there is no discount.
    #[schema(value_type = Option<String>)]
    regular_total: Option<Decimal>,
    /// How many more invoices have the discount. Empty for good, or without one.
    discount_cycles: Option<i32>,
    billing_cycle: String,
    /// Paid until then. The first invoice follows at that time.
    next_due: Option<DateTime<Utc>>,
    /// The current owner still has something to settle, so it can't be taken over yet.
    blocked: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct TakenService {
    id: Uuid,
}

#[derive(sqlx::FromRow)]
struct Offered {
    service_id: Uuid,
    owner: Uuid,
    owner_email: String,
    name: String,
    resource: String,
    provider: String,
    plan: String,
    category: String,
    price: Decimal,
    billing_cycle: String,
    next_due: Option<DateTime<Utc>>,
    discount_type: Option<CouponDiscountType>,
    discount_value: Option<Decimal>,
    discount_cycles: Option<i32>,
}

/// Without the letters and digits that are easily mixed up.
const LETTERS: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

fn new_code() -> String {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    let letters: Vec<char> = bytes.iter().map(|b| LETTERS[(b & 31) as usize] as char).collect();
    letters.chunks(4).map(|c| c.iter().collect::<String>()).collect::<Vec<_>>().join("-")
}

/// Typed or pasted, with or without the dashes.
fn hash(code: &str) -> String {
    let plain: String = code.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_uppercase()).collect();
    hex::encode(Sha256::digest(plain.as_bytes()))
}

/// `a…@example.com`
fn shortened(email: &str) -> String {
    match email.split_once('@') {
        Some((name, host)) => format!("{}…@{host}", name.chars().next().unwrap_or('?')),
        None => "…".into(),
    }
}

/// What has to be settled before a service can change hands.
async fn blockers(db: &mut PgConnection, service: Uuid) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT b.what FROM services s, LATERAL (VALUES
            (1, 'status', s.status::text <> 'running' OR s.lifecycle_state <> 'active' OR s.suspended_for_nonpayment),
            (2, 'cancelled', s.cancel_at_period_end OR EXISTS (SELECT 1 FROM deletion_workflows d WHERE d.service_id = s.id AND d.completed_at IS NULL)),
            (3, 'trial', s.is_trial),
            (4, 'invoice', EXISTS (SELECT 1 FROM invoice_line_items l JOIN invoices i ON i.id = l.invoice_id
                                   WHERE l.service_id = s.id AND i.status::text IN ('draft', 'pending', 'overdue'))),
            (5, 'job', EXISTS (SELECT 1 FROM jobs j WHERE j.service_id = s.id AND j.status::text IN ('queued', 'in_progress'))),
            (6, 'guests', EXISTS (SELECT 1 FROM ocd_guests g WHERE g.service_id = s.id)),
            (7, 'domains', EXISTS (SELECT 1 FROM ocd_domains o WHERE o.service_id = s.id AND o.domain_type = 'custom_domain')
                           OR (SELECT count(*) FROM ocd_domains o WHERE o.service_id = s.id) > 1),
            (8, 'backups', EXISTS (SELECT 1 FROM backup_targets t WHERE t.service_id = s.id)
                           OR EXISTS (SELECT 1 FROM server_backups n WHERE n.service_id = s.id AND n.connected_at IS NOT NULL)),
            (9, 'forwarding', EXISTS (SELECT 1 FROM backup_targets t WHERE t.storage_id = s.id)
                              OR EXISTS (SELECT 1 FROM server_backups n WHERE n.storage_id = s.id AND n.connected_at IS NOT NULL)),
            (10, 'firewall', EXISTS (SELECT 1 FROM service_firewalls f WHERE f.service_id = s.id))
         ) AS b(place, what, there)
         WHERE s.id = $1 AND b.there ORDER BY b.place",
    )
    .bind(service)
    .fetch_all(db)
    .await
}

/// The name of a service of this customer.
async fn own(state: &AppState, customer: Uuid, id: Uuid) -> Result<String, ApiError> {
    sqlx::query_scalar("SELECT name FROM services WHERE id = $1 AND customer_id = $2 AND status::text <> 'terminated'")
        .bind(id)
        .bind(customer)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("service not found".into()))
}

/// Whether a service is being handed over, and what stands in the way.
#[utoipa::path(
    get,
    path = "/{id}/transfer",
    tag = "Storefront Services",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses((status = 200, body = TransferState), (status = 404, body = ErrorResponse))
)]
pub(crate) async fn get_transfer(auth: AuthCustomer, State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<Json<TransferState>, ApiError> {
    own(&state, auth.0.sub, id).await?;
    let (expires_at, backup_password): (Option<DateTime<Utc>>, bool) = sqlx::query_as(
        "SELECT (SELECT expires_at FROM service_transfers WHERE service_id = $1 AND customer_id = $2 AND expires_at > now()),
                EXISTS (SELECT 1 FROM server_backups WHERE service_id = $1)",
    )
    .bind(id)
    .bind(auth.0.sub)
    .fetch_one(&state.db)
    .await?;
    let blockers = blockers(&mut *state.db.acquire().await?, id).await?;
    Ok(Json(TransferState { expires_at, blockers, backup_password }))
}

/// Makes the code with which another account can take the service over. An older one no longer works.
#[utoipa::path(
    post,
    path = "/{id}/transfer",
    tag = "Storefront Services",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = StartTransfer,
    responses((status = 200, body = TransferCode), (status = 400, description = "Something has to be settled first", body = ErrorResponse), (status = 404, body = ErrorResponse))
)]
pub(crate) async fn start_transfer(auth: AuthCustomer, State(state): State<AppState>, Path(id): Path<Uuid>, Json(said): Json<StartTransfer>) -> Result<Json<TransferCode>, ApiError> {
    let customer = auth.0.sub;
    let name = own(&state, customer, id).await?;
    let (email, stored): (String, Option<String>) = sqlx::query_as("SELECT email, password_hash FROM customers WHERE id = $1").bind(customer).fetch_one(&state.db).await?;
    let stored = stored.ok_or_else(|| ApiError::BadRequest("Set a VaultScope password first.".into()))?;
    if tries(&state, customer, "transfer_password_failed").await? >= WRONG_PASSWORDS_AN_HOUR {
        return Err(ApiError::BadRequest("Too many wrong passwords. Try again in an hour.".into()));
    }
    if said.password.len() > 256 || !crate::routes::auth::verify_password_constant_time(&said.password, Some(&stored)).await? {
        record(&state.db, Some(customer), ActorType::Customer, &email, "security", "transfer_password_failed", &id.to_string(), "Wrong password while handing over a service").await?;
        return Err(ApiError::BadRequest("Current password is incorrect".into()));
    }
    if !blockers(&mut *state.db.acquire().await?, id).await?.is_empty() {
        return Err(ApiError::BadRequest("Something has to be settled before this service can be handed over. Load the page again.".into()));
    }
    let code = new_code();
    let expires_at = Utc::now() + Duration::days(VALID_DAYS);
    sqlx::query(
        "INSERT INTO service_transfers (service_id, customer_id, code_hash, expires_at) VALUES ($1, $2, $3, $4)
         ON CONFLICT (service_id) DO UPDATE SET customer_id = EXCLUDED.customer_id, code_hash = EXCLUDED.code_hash, created_at = now(), expires_at = EXCLUDED.expires_at",
    )
    .bind(id)
    .bind(customer)
    .bind(hash(&code))
    .bind(expires_at)
    .execute(&state.db)
    .await?;
    by_customer(&state, &auth.0, "services", "transfer_started", id, format!("Made a code to hand over \"{name}\""));
    let body = format!(
        "Hello,\n\nA code to hand over \"{name}\" to another account was just created in your account. Whoever has it can take the service over within {VALID_DAYS} days.\n\nIf this wasn't you, withdraw the code in the settings of the service and change your password.\n\nVaultScope\n\n---\n\nHallo,\n\nin Ihrem Konto wurde gerade ein Code erstellt, mit dem sich „{name}“ an ein anderes Konto übergeben lässt. Wer ihn hat, kann den Dienst innerhalb von {VALID_DAYS} Tagen übernehmen.\n\nWaren Sie das nicht, ziehen Sie den Code in den Einstellungen des Dienstes zurück und ändern Sie Ihr Passwort.\n\nVaultScope"
    );
    let mailing = state.clone();
    tokio::spawn(async move { crate::mailer::send_email(&mailing, &email, "[VaultScope] A service is being handed over", &body, None).await });
    Ok(Json(TransferCode { code, expires_at }))
}

/// Withdraws the code.
#[utoipa::path(
    delete,
    path = "/{id}/transfer",
    tag = "Storefront Services",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses((status = 200, body = OkResponse), (status = 404, body = ErrorResponse))
)]
pub(crate) async fn end_transfer(auth: AuthCustomer, State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<Json<OkResponse>, ApiError> {
    let name = own(&state, auth.0.sub, id).await?;
    let done = sqlx::query("DELETE FROM service_transfers WHERE service_id = $1").bind(id).execute(&state.db).await?;
    if done.rows_affected() > 0 {
        by_customer(&state, &auth.0, "services", "transfer_withdrawn", id, format!("Withdrew the code to hand over \"{name}\""));
    }
    Ok(Json(OkResponse { ok: true }))
}

/// How often something went wrong in the last hour.
async fn tries(state: &AppState, customer: Uuid, action: &str) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT count(*) FROM activity_log WHERE actor_id = $1 AND action = $2 AND created_at > now() - interval '1 hour'").bind(customer).bind(action).fetch_one(&state.db).await
}

/// The service a code is for. With `lock` it stays as it is until the end of the transaction.
async fn offered(db: &mut PgConnection, code: &str, lock: bool) -> Result<Option<Offered>, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT s.id AS service_id, s.customer_id AS owner, o.email AS owner_email, s.name, s.provider_resource_id AS resource, p.provider, p.name AS plan, p.category,
                s.price, p.billing_cycle::text AS billing_cycle, s.next_due,
                s.coupon_discount_type AS discount_type, s.coupon_discount_value AS discount_value, s.coupon_cycles_remaining AS discount_cycles
         FROM service_transfers t
         JOIN services s ON s.id = t.service_id AND s.customer_id = t.customer_id
         JOIN customers o ON o.id = s.customer_id
         JOIN products p ON p.id = s.product_id
         WHERE t.code_hash = $1 AND t.expires_at > now() AND s.status::text <> 'terminated'{}",
        if lock { " FOR UPDATE OF s, t" } else { "" }
    ))
    .bind(hash(code))
    .fetch_optional(db)
    .await
}

/// Finds the service behind a code, for somebody who may take it over.
async fn found(state: &AppState, auth: &AuthCustomer, db: &mut PgConnection, code: &str, lock: bool) -> Result<Offered, ApiError> {
    let customer = auth.0.sub;
    if tries(state, customer, "transfer_code_failed").await? >= WRONG_CODES_AN_HOUR {
        return Err(ApiError::BadRequest("Too many wrong codes. Try again in an hour.".into()));
    }
    let Some(one) = offered(db, code, lock).await? else {
        record(&state.db, Some(customer), ActorType::Customer, &auth.0.email, "services", "transfer_code_failed", "", "Entered a transfer code that doesn't exist").await?;
        return Err(ApiError::NotFound("This code doesn't exist, or it is no longer valid.".into()));
    };
    if one.owner == customer {
        return Err(ApiError::BadRequest("This service is already in your account. Enter the code in the account that takes it over.".into()));
    }
    Ok(one)
}

/// What an invoice for it comes to, and what it would be without the discount.
async fn totals(state: &AppState, one: &Offered) -> (Decimal, Option<Decimal>) {
    let rate = crate::reliablesite_catalog::load_tax_policy(&state.db, &state.config).await.rate_percent;
    let total = |net| super::orders::compute_order_totals_with_rate(net, rate).2;
    let off = match (&one.discount_type, one.discount_value) {
        (Some(kind), Some(value)) if one.discount_cycles.is_none_or(|n| n > 0) => vaultscope_db::coupon_math::discount_for(kind, value, one.price),
        _ => Decimal::ZERO,
    };
    (total(one.price - off), (off > Decimal::ZERO).then(|| total(one.price)))
}

/// Shows what somebody with a code would take over.
#[utoipa::path(
    post,
    path = "/look",
    tag = "Storefront Services",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    request_body = UsedCode,
    responses((status = 200, body = OfferedService), (status = 404, description = "No such code", body = ErrorResponse))
)]
pub(crate) async fn look_at_transfer(auth: AuthCustomer, State(state): State<AppState>, Json(said): Json<UsedCode>) -> Result<Json<OfferedService>, ApiError> {
    let mut db = state.db.acquire().await?;
    let one = found(&state, &auth, &mut db, &said.code, false).await?;
    let blocked = !blockers(&mut db, one.service_id).await?.is_empty();
    let (total, regular_total) = totals(&state, &one).await;
    Ok(Json(OfferedService {
        owner: shortened(&one.owner_email),
        total,
        discount_cycles: one.discount_cycles.filter(|_| regular_total.is_some()),
        regular_total,
        name: one.name,
        plan: one.plan,
        category: one.category,
        billing_cycle: one.billing_cycle,
        next_due: one.next_due,
        blocked,
    }))
}

/// Takes the service over
///
/// From then on it is in this account, and so are its invoices.
#[utoipa::path(
    post,
    path = "/accept",
    tag = "Storefront Services",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    request_body = AcceptTransfer,
    responses((status = 200, body = TakenService), (status = 400, description = "It can't be taken over right now", body = ErrorResponse), (status = 404, description = "No such code", body = ErrorResponse))
)]
pub(crate) async fn accept_transfer(auth: AuthCustomer, State(state): State<AppState>, headers: HeaderMap, Json(said): Json<AcceptTransfer>) -> Result<Json<TakenService>, ApiError> {
    let customer = auth.0.sub;
    if !said.agreed {
        return Err(ApiError::BadRequest("Please agree to the terms first.".into()));
    }
    let (email, verified, name, address, city, country): (String, bool, String, String, String, String) = sqlx::query_as(
        "SELECT email, email_verified, name, COALESCE(address, ''), COALESCE(city, ''), COALESCE(country, '') FROM customers WHERE id = $1 AND status::text = 'active' AND lifecycle_state = 'active'",
    )
    .bind(customer)
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::Unauthorized)?;
    if !verified {
        return Err(ApiError::BadRequest("Please confirm your email address first.".into()));
    }
    if [&name, &address, &city, &country].iter().any(|v| v.trim().is_empty()) {
        return Err(ApiError::BadRequest("Complete the billing address in your account first.".into()));
    }

    let mut tx = state.db.begin().await?;
    // Orders lock the customer as well, so the limit below holds.
    sqlx::query("SELECT 1 FROM customers WHERE id = $1 FOR UPDATE").bind(customer).execute(&mut *tx).await?;
    let one = found(&state, &auth, &mut tx, &said.code, true).await?;
    if !blockers(&mut tx, one.service_id).await?.is_empty() {
        return Err(ApiError::BadRequest("The current owner still has to settle something before you can take this service over.".into()));
    }
    let (total, _) = totals(&state, &one).await;
    if total != said.total {
        return Err(ApiError::BadRequest("The price has changed. Enter the code again to see the new one.".into()));
    }
    let id = one.service_id;
    let full: bool = sqlx::query_scalar(
        "SELECT p.user_limit > 0 AND (SELECT count(*) FROM services o WHERE o.customer_id = $2 AND o.product_id = p.id AND o.status::text <> 'terminated') >= p.user_limit
         FROM services s JOIN products p ON p.id = s.product_id WHERE s.id = $1",
    )
    .bind(id)
    .bind(customer)
    .fetch_one(&mut *tx)
    .await?;
    if full {
        return Err(ApiError::BadRequest("You already have as many of this product as one account can have.".into()));
    }
    // What came with it goes along.
    sqlx::query("UPDATE partner_addon_grants SET customer_id = $2 WHERE service_id = $1").bind(id).bind(customer).execute(&mut *tx).await?;
    sqlx::query("UPDATE services SET customer_id = $2, ocd_group_id = NULL, updated_at = now() WHERE id = $1").bind(id).bind(customer).execute(&mut *tx).await?;
    sqlx::query("UPDATE ocd_domains SET customer_id = $2, updated_at = now() WHERE service_id = $1").bind(id).bind(customer).execute(&mut *tx).await?;
    // Links to files and what is remembered about backups belong to the old account. The backups themselves stay where they are.
    for gone in [
        "DELETE FROM service_transfers WHERE service_id = $1",
        "UPDATE ocd_moves SET state = 'cancelled', code_hash = NULL, finished_at = now() WHERE state = 'waiting' AND $1 = ANY (service_ids)",
        "DELETE FROM storage_shares WHERE service_id = $1",
        "DELETE FROM server_backups WHERE service_id = $1 OR storage_id = $1",
        "DELETE FROM backup_copies WHERE service_id = $1 OR storage_id = $1",
        "DELETE FROM key_approvals WHERE service_id = $1",
        "DELETE FROM customer_alerts WHERE service_id = $1",
    ] {
        sqlx::query(gone).bind(id).execute(&mut *tx).await?;
    }
    let agent: String = headers.get(axum::http::header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or_default().chars().take(300).collect();
    let ip = crate::middleware::rate_limit::extract_trusted_client_ip(&headers, None).unwrap_or_default();
    sqlx::query("INSERT INTO customer_consents (customer_id, service_id, consent_type, document_version, ip_address, user_agent) VALUES ($1, $2, 'service_transfer', '2026-12', $3, $4)")
        .bind(customer)
        .bind(id)
        .bind(ip)
        .bind(agent)
        .execute(&mut *tx)
        .await?;

    // The panel comes last: if it refuses, nothing has changed.
    let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
    let server = (one.provider == "ocd_engine" && engine.is_live_pelican()).then(|| engine.parse_pelican_server_id(&one.resource)).flatten();
    let mut before = None;
    if let Some(server) = server {
        let user = panel_account(&state, &engine, customer, &email).await?;
        before = Some((server, give(&engine, server, user.id).await?));
    }
    if let Err(e) = tx.commit().await {
        if let Some((server, user)) = before {
            if let Err(e) = give(&engine, server, user).await {
                tracing::error!(service = %id, server, user, error = ?e, "a transfer failed and its server is with the wrong user in the panel");
            }
        }
        return Err(e.into());
    }

    record(&state.db, Some(one.owner), ActorType::Customer, &one.owner_email, "services", "transfer_done", &id.to_string(), &format!("Handed over \"{}\" to {email}", one.name)).await?;
    by_customer(&state, &auth.0, "services", "transfer_accepted", id, format!("Took over \"{}\"", one.name));
    let service = one.name.clone();
    tokio::spawn(async move {
        let to_owner = format!(
            "Hello,\n\n\"{service}\" now belongs to the account {email}. You will get no more invoices for it.\n\nVaultScope\n\n---\n\nHallo,\n\n„{service}“ gehört jetzt zum Konto {email}. Sie bekommen dafür keine Rechnungen mehr.\n\nVaultScope"
        );
        crate::mailer::send_email(&state, &one.owner_email, "[VaultScope] Your service was handed over", &to_owner, None).await;
        let to_new = format!(
            "Hello,\n\n\"{service}\" is now in your account. The next invoice for it goes to you.\n\nThe previous owner knows the passwords that were used so far. Change them in the dashboard and in the software that runs there.\n\nVaultScope\n\n---\n\nHallo,\n\n„{service}“ ist jetzt in Ihrem Konto. Die nächste Rechnung dafür geht an Sie.\n\nDer bisherige Besitzer kennt die Passwörter, die bisher galten. Ändern Sie sie im Dashboard und in der Software, die dort läuft.\n\nVaultScope"
        );
        crate::mailer::send_email(&state, &email, "[VaultScope] You took over a service", &to_new, None).await;
    });
    Ok(Json(TakenService { id }))
}

/// Gives a server in the panel to another user. Returns whose it was.
async fn give(engine: &vaultscope_connectors::ocd_engine::OcdEngine, server: i64, user: i64) -> Result<i64, ApiError> {
    engine.set_server_owner(server, user).await.map_err(|e| {
        tracing::warn!(server, user, error = %e, "the panel did not hand a server over");
        ApiError::BadRequest("The OCD panel did not answer. Try again in a minute.".into())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_code_is_read_however_it_is_typed() {
        let code = new_code();
        assert_eq!((code.len(), code.matches('-').count()), (19, 3), "{code}");
        assert_eq!(hash(&code), hash(&format!("  {} ", code.to_lowercase().replace('-', " "))));
        assert_ne!(code, new_code());
        assert_eq!(shortened("alex@example.com"), "a…@example.com");
    }
}
