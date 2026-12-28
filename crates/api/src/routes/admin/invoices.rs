use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::header;
use axum::response::Response;
use axum::Json;
use chrono::NaiveDate;
use serde::Deserialize;
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::auth::AuthAdmin;
use crate::error::ApiError;
use crate::openapi::ErrorResponse;
use crate::state::AppState;
use crate::validation::{
    validate_greater_than_zero, validate_required_string, validate_string_length,
    MAX_SHORT_STRING_LENGTH, MAX_STRING_LENGTH,
};
use rust_decimal::Decimal;
use vaultscope_db::models::{Customer, Invoice, InvoiceLineItem, InvoiceStatus};

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(get_comprehensive_stats))
        .routes(routes!(get_stats))
        .routes(routes!(list, create))
        .routes(routes!(get_one, update, delete))
        .routes(routes!(download_pdf))
        .routes(routes!(send))
        .routes(routes!(mark_paid))
        .routes(routes!(list_line_items))
}

#[derive(Deserialize, IntoParams)]
pub(crate) struct ListParams {
    customer_id: Option<Uuid>,
    status: Option<InvoiceStatus>,
    limit: Option<i64>,
    offset: Option<i64>,
}

#[utoipa::path(
    get,
    path = "/",
    tag = "Admin Invoices",
    security(("bearer_auth" = [])),
    params(ListParams),
    responses((status = 200, description = "List invoices", body = Vec<Invoice>))
)]
pub(crate) async fn list(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Query(params): Query<ListParams>,
) -> Result<Json<Vec<Invoice>>, ApiError> {
    crate::require_permission!(auth, state, "invoices.view");
    let limit = params.limit.unwrap_or(50).clamp(1, 500);
    let offset = params.offset.unwrap_or(0).max(0);

    let invoices: Vec<Invoice> = match (params.customer_id, params.status) {
        (Some(cid), Some(status)) => {
            sqlx::query_as(
                "SELECT * FROM invoices WHERE customer_id = $1 AND status = $2::invoice_status ORDER BY created_at DESC LIMIT $3 OFFSET $4"
            )
            .bind(cid)
            .bind(status)
            .bind(limit)
            .bind(offset)
            .fetch_all(&state.db)
            .await?
        }
        (Some(cid), None) => {
            sqlx::query_as(
                "SELECT * FROM invoices WHERE customer_id = $1 ORDER BY created_at DESC LIMIT $2 OFFSET $3"
            )
            .bind(cid)
            .bind(limit)
            .bind(offset)
            .fetch_all(&state.db)
            .await?
        }
        (None, Some(status)) => {
            sqlx::query_as(
                "SELECT * FROM invoices WHERE status = $1::invoice_status ORDER BY created_at DESC LIMIT $2 OFFSET $3"
            )
            .bind(status)
            .bind(limit)
            .bind(offset)
            .fetch_all(&state.db)
            .await?
        }
        (None, None) => {
            sqlx::query_as(
                "SELECT * FROM invoices ORDER BY created_at DESC LIMIT $1 OFFSET $2"
            )
            .bind(limit)
            .bind(offset)
            .fetch_all(&state.db)
            .await?
        }
    };

    Ok(Json(invoices))
}

#[utoipa::path(
    get,
    path = "/{id}",
    tag = "Admin Invoices",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Invoice ID")),
    responses(
        (status = 200, description = "Invoice details", body = Invoice),
        (status = 404, description = "Invoice not found", body = ErrorResponse)
    )
)]
pub(crate) async fn get_one(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Invoice>, ApiError> {
    crate::require_permission!(auth, state, "invoices.view");
    let invoice: Invoice = sqlx::query_as("SELECT * FROM invoices WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or(ApiError::NotFound("invoice not found".into()))?;
    Ok(Json(invoice))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct LineItemInput {
    description: String,
    quantity: i32,
    unit_price: Decimal,
    service_id: Option<Uuid>,
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct CreateInvoice {
    customer_id: Uuid,
    due_date: NaiveDate,
    tax_rate: Decimal,
    notes: Option<String>,
    line_items: Vec<LineItemInput>,
}

#[utoipa::path(
    post,
    path = "/",
    tag = "Admin Invoices",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    request_body = CreateInvoice,
    responses(
        (status = 200, description = "Draft invoice created", body = Invoice),
        (status = 400, description = "Invalid input", body = ErrorResponse)
    )
 )]
pub(crate) async fn create(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Json(payload): Json<CreateInvoice>,
) -> Result<Json<Invoice>, ApiError> {
    crate::require_permission!(auth, state, "invoices.create");
    // Validate inputs
    if payload.line_items.is_empty() {
        return Err(ApiError::BadRequest(
            "At least one line item is required".into(),
        ));
    }

    for item in &payload.line_items {
        validate_required_string(&item.description, "Description")?;
        validate_string_length(&item.description, "Description", MAX_SHORT_STRING_LENGTH)?;
        validate_greater_than_zero(item.quantity, "Quantity")?;
        if item.unit_price < Decimal::ZERO {
            return Err(ApiError::BadRequest("Unit price must be positive".into()));
        }
    }

    if payload.tax_rate < Decimal::ZERO || payload.tax_rate > Decimal::from(100) {
        return Err(ApiError::BadRequest(
            "Tax rate must be between 0 and 100".into(),
        ));
    }

    if let Some(ref notes) = payload.notes {
        validate_string_length(notes, "Notes", MAX_STRING_LENGTH)?;
    }

    let mut subtotal = Decimal::ZERO;
    let mut normalized_items: Vec<(String, i32, Decimal, Decimal, Option<Uuid>)> =
        Vec::with_capacity(payload.line_items.len());
    for item in &payload.line_items {
        let unit_price = item.unit_price.round_dp(2);
        let item_total = Decimal::from(item.quantity)
            .checked_mul(unit_price)
            .ok_or_else(|| ApiError::BadRequest("Line item total overflow".into()))?
            .round_dp(2);
        subtotal = subtotal
            .checked_add(item_total)
            .ok_or_else(|| ApiError::BadRequest("Invoice subtotal overflow".into()))?;
        normalized_items.push((
            item.description.clone(),
            item.quantity,
            unit_price,
            item_total,
            item.service_id,
        ));
    }
    subtotal = subtotal.round_dp(2);

    let tax_rate_pct = payload.tax_rate.round_dp(2);
    let tax_amount = subtotal
        .checked_mul(tax_rate_pct / Decimal::from(100))
        .ok_or_else(|| ApiError::BadRequest("Invoice tax amount overflow".into()))?
        .round_dp(2);
    let total = subtotal
        .checked_add(tax_amount)
        .ok_or_else(|| ApiError::BadRequest("Invoice total overflow".into()))?
        .round_dp(2);

    let mut tx = state.db.begin().await?;

    let seq_num: i64 = sqlx::query_scalar("SELECT nextval('invoice_number_seq')")
        .fetch_one(&mut *tx)
        .await?;
    let invoice_number = format!(
        "INV-{}-{:06}",
        chrono::Utc::now().format("%Y%m"),
        seq_num
    );

    let invoice: Invoice = sqlx::query_as(
        r#"INSERT INTO invoices (invoice_number, customer_id, status, subtotal, tax_rate, tax_amount, total, issue_date, due_date, notes)
           VALUES ($1, $2, $3::invoice_status, $4, $5, $6, $7, CURRENT_DATE, $8, $9)
           RETURNING *"#
    )
    .bind(&invoice_number)
    .bind(payload.customer_id)
    .bind(InvoiceStatus::Draft)
    .bind(subtotal)
    .bind(tax_rate_pct)
    .bind(tax_amount)
    .bind(total)
    .bind(payload.due_date)
    .bind(payload.notes.unwrap_or_default())
    .fetch_one(&mut *tx)
    .await?;

    for (idx, (description, quantity, unit_price, item_total, service_id)) in
        normalized_items.into_iter().enumerate()
    {
        sqlx::query(
            r#"INSERT INTO invoice_line_items (invoice_id, description, quantity, unit_price, total, service_id, sort_order)
               VALUES ($1, $2, $3, $4, $5, $6, $7)"#
        )
        .bind(invoice.id)
        .bind(description)
        .bind(quantity)
        .bind(unit_price)
        .bind(item_total)
        .bind(service_id)
        .bind(idx as i32)
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await?;

    Ok(Json(invoice))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct UpdateInvoice {
    status: Option<InvoiceStatus>,
    due_date: Option<NaiveDate>,
    notes: Option<String>,
}

fn validate_invoice_update(
    existing_status: &InvoiceStatus,
    next_status: Option<&InvoiceStatus>,
    changing_due_date: bool,
    changing_notes: bool,
) -> Result<(), ApiError> {
    if *existing_status != InvoiceStatus::Draft && (changing_due_date || changing_notes) {
        return Err(ApiError::BadRequest(
            "Finalized GoBD invoices cannot have due_date or notes modified".into(),
        ));
    }

    if matches!(existing_status, InvoiceStatus::Paid | InvoiceStatus::Void) {
        if let Some(target) = next_status {
            if target != existing_status {
                return Err(ApiError::BadRequest(format!(
                    "Invalid invoice status transition from {:?} to {:?}; finalized GoBD invoices cannot change status",
                    existing_status, target
                )));
            }
        }
        return Ok(());
    }

    if let Some(target) = next_status {
        let allowed = match existing_status {
            InvoiceStatus::Draft => matches!(
                target,
                InvoiceStatus::Draft | InvoiceStatus::Pending | InvoiceStatus::Void
            ),
            InvoiceStatus::Pending | InvoiceStatus::Overdue => matches!(
                target,
                InvoiceStatus::Pending | InvoiceStatus::Overdue | InvoiceStatus::Paid | InvoiceStatus::Void
            ),
            InvoiceStatus::Paid | InvoiceStatus::Void => target == existing_status,
        };
        if !allowed {
            return Err(ApiError::BadRequest(format!(
                "Invalid invoice status transition from {:?} to {:?}",
                existing_status, target
            )));
        }
    }
    Ok(())
}

fn ensure_invoice_deletable(
    status: &InvoiceStatus,
    retention_hold: bool,
) -> Result<(), ApiError> {
    if retention_hold {
        return Err(ApiError::Forbidden);
    }
    if *status != InvoiceStatus::Draft {
        return Err(ApiError::BadRequest(
            "Finalized, paid, overdue, or voided GoBD invoices cannot be deleted; mark void or issue a credit note instead".into(),
        ));
    }
    Ok(())
}

#[utoipa::path(
    put,
    path = "/{id}",
    tag = "Admin Invoices",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Invoice ID")),
    request_body = UpdateInvoice,
    responses(
        (status = 200, description = "Invoice updated", body = Invoice),
        (status = 404, description = "Invoice not found", body = ErrorResponse)
    )
)]
pub(crate) async fn update(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<UpdateInvoice>,
) -> Result<Json<Invoice>, ApiError> {
    crate::require_permission!(auth, state, "invoices.edit");
    if let Some(ref notes) = payload.notes {
        validate_string_length(notes, "Notes", MAX_STRING_LENGTH)?;
    }

    let mut tx = state.db.begin().await?;
    let existing: Invoice = sqlx::query_as("SELECT * FROM invoices WHERE id = $1 FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(ApiError::NotFound("invoice not found".into()))?;

    validate_invoice_update(
        &existing.status,
        payload.status.as_ref(),
        payload.due_date.is_some(),
        payload.notes.is_some(),
    )?;

    let invoice: Invoice = sqlx::query_as(
        r#"UPDATE invoices
           SET status = COALESCE($1::invoice_status, status),
               paid_at = CASE WHEN $1::invoice_status = 'paid' THEN COALESCE(paid_at, now()) ELSE paid_at END,
               due_date = COALESCE($2, due_date),
               notes = COALESCE($3, notes),
               updated_at = now()
           WHERE id = $4
           RETURNING *"#,
    )
    .bind(payload.status)
    .bind(payload.due_date)
    .bind(payload.notes)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ApiError::NotFound("invoice not found".into()))?;
    vaultscope_db::billing::keep_address(&mut *tx, id).await?;

    tx.commit().await?;

    // The same follows as from "mark paid": what the invoice was for is set up or switched back on.
    if invoice.status == InvoiceStatus::Paid && existing.status != InvoiceStatus::Paid {
        crate::payments::spawn_after_invoice_paid(&state, invoice.id, "Marked paid by staff");
        crate::mailer::spawn_invoice_paid_notification(state.clone(), invoice.id);
    }
    Ok(Json(invoice))
}

#[utoipa::path(
    delete,
    path = "/{id}",
    tag = "Admin Invoices",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Invoice ID")),
    responses(
        (status = 200, description = "Invoice deleted"),
        (status = 404, description = "Invoice not found", body = ErrorResponse)
    )
)]
pub(crate) async fn delete(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<()>, ApiError> {
    crate::require_permission!(auth, state, "invoices.delete");

    let mut tx = state.db.begin().await?;
    let existing: Option<(String, InvoiceStatus, bool)> = sqlx::query_as(
        "SELECT invoice_number, status, COALESCE(retention_hold, false) FROM invoices WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;

    let (invoice_number, status, retention_hold) =
        existing.ok_or_else(|| ApiError::NotFound("invoice not found".into()))?;
    ensure_invoice_deletable(&status, retention_hold)?;

    sqlx::query("SET LOCAL vaultscope.allow_admin_invoice_delete = 'true'")
        .execute(&mut *tx)
        .await?;

    sqlx::query("UPDATE invoices SET corrects_invoice_id = NULL WHERE corrects_invoice_id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;

    sqlx::query("DELETE FROM invoice_line_items WHERE invoice_id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;

    sqlx::query("DELETE FROM invoices WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;

    tx.commit().await?;

    crate::activity::spawn_record(
        state.db.clone(),
        Some(auth.0.sub),
        vaultscope_db::models::ActorType::Staff,
        auth.0.email.clone(),
        "billing".to_string(),
        "invoice_deleted".to_string(),
        invoice_number.clone(),
        format!("Admin {} deleted invoice {}", auth.0.email, invoice_number),
    );

    Ok(Json(()))
}

#[utoipa::path(
    post,
    path = "/{id}/send",
    tag = "Admin Invoices",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Draft invoice ID")),
    responses(
        (status = 200, description = "Invoice finalized to pending and emailed to customer", body = Invoice),
        (status = 404, description = "Draft invoice not found", body = ErrorResponse)
    )
)]
pub(crate) async fn send(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Invoice>, ApiError> {
    crate::require_permission!(auth, state, "invoices.edit");
    let invoice: Invoice = sqlx::query_as(
        r#"UPDATE invoices
           SET status = 'pending'::invoice_status,
               updated_at = now()
           WHERE id = $1 AND status = 'draft'::invoice_status
           RETURNING *"#,
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound("draft invoice not found".into()))?;
    vaultscope_db::billing::keep_address(&state.db, id).await?;

    let _ = dispatch_invoice_email(&state, &invoice).await;

    Ok(Json(invoice))
}

async fn dispatch_invoice_email(
    state: &AppState,
    invoice: &Invoice,
) -> Result<(), ApiError> {
    let Some(customer_id) = invoice.customer_id else {
        return Ok(());
    };

    let customer: Option<(String, String)> = sqlx::query_as(
        "SELECT name, email FROM customers WHERE id = $1"
    )
    .bind(customer_id)
    .fetch_optional(&state.db)
    .await?;

    let (customer_name, customer_email) = match customer {
        Some(c) => c,
        None => return Ok(()),
    };

    // Security: Only include verified billing emails in CC
    let cc_emails: Vec<String> = sqlx::query_scalar(
        "SELECT email FROM customer_billing_emails WHERE customer_id = $1 AND verified = true"
    )
    .bind(customer_id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    let Some(smtp_host) = state.config.smtp_relay_host() else {
        tracing::warn!("SMTP is not configured (SMTP_HOST unset); invoice email to {} not sent", customer_email);
        return Ok(());
    };
    let smtp_user = state.config.smtp_username.clone().unwrap_or_else(|| "system@vaultscope.de".to_string());
    let smtp_pass = state.config.smtp_password.clone().unwrap_or_default();
    let smtp_from = state.config.smtp_from.clone().unwrap_or_else(|| "system@vaultscope.de".to_string());

    let billing_url = format!(
        "{}/dashboard/profile/billing",
        state.config.storefront_url.trim_end_matches('/')
    );
    let subject = crate::mailer::sanitize_email_header(&format!("Invoice {} from VaultScope", invoice.invoice_number));
    let body = format!(
"Hello {},

A new invoice has been generated for your account.

Invoice Number: {}
Total Amount: €{}
Due Date: {}

You can view and pay your invoice directly in the VaultScope customer dashboard:
{}

Best regards,
The VaultScope Billing Team",
        customer_name, invoice.invoice_number, invoice.total, invoice.due_date, billing_url
    );

    let from_m = match smtp_from.parse() {
        Ok(m) => m,
        Err(_) => return Ok(()),
    };
    let to_m = match customer_email.parse() {
        Ok(m) => m,
        Err(_) => return Ok(()),
    };

    let mut builder = lettre::Message::builder()
        .from(from_m)
        .to(to_m)
        .subject(subject);

    for cc_addr in &cc_emails {
        if let Ok(mailbox) = cc_addr.parse() {
            builder = builder.cc(mailbox);
        }
    }

    let email = match builder.body(body) {
        Ok(m) => m,
        Err(e) => {
            tracing::error!("Failed to build invoice email: {:?}", e);
            return Ok(());
        }
    };

    let creds = lettre::transport::smtp::authentication::Credentials::new(smtp_user, smtp_pass);
    let mailer = match lettre::SmtpTransport::relay(&smtp_host) {
        Ok(b) => b
            .credentials(creds)
            .timeout(Some(std::time::Duration::from_secs(15)))
            .build(),
        Err(e) => {
            tracing::error!("Failed to build SMTP relay: {:?}", e);
            return Ok(());
        }
    };

    let send_res = tokio::task::spawn_blocking(move || lettre::Transport::send(&mailer, &email)).await;
    match send_res {
        Ok(Ok(_)) => {
            tracing::info!("Invoice email sent successfully to {} with CCs: {:?}", customer_email, cc_emails);
        }
        Ok(Err(e)) => {
            tracing::error!("Could not send invoice email (primary: {}, CCs: {:?}): {:?}", customer_email, cc_emails, e);
        }
        Err(e) => {
            tracing::error!("Invoice email dispatch task failed (primary: {}): {:?}", customer_email, e);
        }
    }

    Ok(())
}

#[utoipa::path(
    post,
    path = "/{id}/mark-paid",
    tag = "Admin Invoices",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Invoice ID")),
    responses(
        (status = 200, description = "Invoice marked paid", body = Invoice),
        (status = 400, description = "Voided invoice cannot be marked paid", body = ErrorResponse),
        (status = 404, description = "Invoice not found", body = ErrorResponse)
    )
)]
pub(crate) async fn mark_paid(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Invoice>, ApiError> {
    crate::require_permission!(auth, state, "invoices.edit");
    let existing: Invoice = sqlx::query_as("SELECT * FROM invoices WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or(ApiError::NotFound("invoice not found".into()))?;

    if existing.status == InvoiceStatus::Void || existing.status == InvoiceStatus::Draft {
        return Err(ApiError::BadRequest(
            "Cannot mark a draft or voided invoice as paid".into(),
        ));
    }

    let invoice: Invoice = sqlx::query_as(
        r#"UPDATE invoices
           SET status = 'paid'::invoice_status,
               paid_at = COALESCE(paid_at, now()),
               updated_at = now()
           WHERE id = $1 AND status NOT IN ('void'::invoice_status, 'draft'::invoice_status)
           RETURNING *"#,
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound("invoice not found".into()))?;

    if existing.status != InvoiceStatus::Paid {
        crate::payments::spawn_after_invoice_paid(&state, invoice.id, "Marked paid by staff");
        crate::mailer::spawn_invoice_paid_notification(state.clone(), invoice.id);
    }
    Ok(Json(invoice))
}

#[utoipa::path(
    get,
    path = "/{id}/line-items",
    tag = "Admin Invoices",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Invoice ID")),
    responses((status = 200, description = "List invoice line items", body = Vec<InvoiceLineItem>))
)]
pub(crate) async fn list_line_items(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(invoice_id): Path<Uuid>,
) -> Result<Json<Vec<InvoiceLineItem>>, ApiError> {
    crate::require_permission!(auth, state, "invoices.view");
    let items: Vec<InvoiceLineItem> = sqlx::query_as(
        "SELECT * FROM invoice_line_items WHERE invoice_id = $1 ORDER BY sort_order",
    )
    .bind(invoice_id)
    .fetch_all(&state.db)
    .await?;

    Ok(Json(items))
}

#[derive(serde::Serialize, ToSchema)]
pub struct InvoiceStats {
    pub unpaid_total: rust_decimal::Decimal,
    pub unpaid_count: i64,
}

#[utoipa::path(
    get,
    path = "/stats",
    tag = "Admin Invoices",
    security(("bearer_auth" = [])),
    responses((status = 200, description = "Unpaid invoice totals", body = InvoiceStats))
)]
pub(crate) async fn get_stats(
    auth: AuthAdmin,
    State(state): State<AppState>,
) -> Result<Json<InvoiceStats>, ApiError> {
    crate::require_permission!(auth, state, "invoices.view");
    let row: (Option<rust_decimal::Decimal>, Option<i64>) = sqlx::query_as(
        "SELECT SUM(total), COUNT(*) FROM invoices WHERE status = 'pending'::invoice_status OR status = 'overdue'::invoice_status"
    )
    .fetch_one(&state.db)
    .await?;

    Ok(Json(InvoiceStats {
        unpaid_total: row.0.unwrap_or_default(),
        unpaid_count: row.1.unwrap_or(0),
    }))
}

#[derive(serde::Serialize, ToSchema)]
pub struct ComprehensiveStats {
    pub unpaid_invoices: i64,
    pub paid_invoices: i64,
    pub revenue: rust_decimal::Decimal,
    pub profit: rust_decimal::Decimal,
    pub stripe_balance: rust_decimal::Decimal,
    pub revenue_per_month: Vec<MonthlyRevenue>,
    pub infrastructure_cost: rust_decimal::Decimal,
    pub top_clients: Vec<ClientSpent>,
    pub coupons_loss: rust_decimal::Decimal,
    pub top_products: Vec<ProductSales>,
}

#[derive(serde::Serialize, ToSchema)]
pub struct MonthlyRevenue {
    pub month: String,
    pub revenue: rust_decimal::Decimal,
}

#[derive(serde::Serialize, ToSchema)]
pub struct ClientSpent {
    pub customer_id: uuid::Uuid,
    pub name: String,
    pub total_spent: rust_decimal::Decimal,
}

#[derive(serde::Serialize, ToSchema)]
pub struct ProductSales {
    pub name: String,
    pub count: i64,
}

#[utoipa::path(
    get,
    path = "/stats/comprehensive",
    tag = "Admin Invoices",
    security(("bearer_auth" = [])),
    responses((status = 200, description = "Comprehensive billing and revenue analytics", body = ComprehensiveStats))
)]
pub(crate) async fn get_comprehensive_stats(
    auth: AuthAdmin,
    State(state): State<AppState>,
) -> Result<Json<ComprehensiveStats>, ApiError> {
    crate::require_permission!(auth, state, "invoices.view");
    // 1. Unpaid vs Paid Invoices
    let unpaid: (Option<i64>,) =
        sqlx::query_as("SELECT count(*) FROM invoices WHERE status IN ('pending', 'overdue')")
            .fetch_one(&state.db)
            .await
            .unwrap_or((Some(0),));
    let paid: (Option<i64>,) =
        sqlx::query_as("SELECT count(*) FROM invoices WHERE status = 'paid'")
            .fetch_one(&state.db)
            .await
            .unwrap_or((Some(0),));

    // 2. Revenue vs Profit & 5. Infrastructure Cost
    // Infrastructure cost = sum of products.cost for active services
    let cost_row: (Option<rust_decimal::Decimal>,) = sqlx::query_as(
        "SELECT SUM(p.cost) FROM services s JOIN products p ON s.product_id = p.id WHERE s.status = 'running'"
    )
    .fetch_one(&state.db)
    .await
    .unwrap_or((None,));
    let infrastructure_cost = cost_row.0.unwrap_or_default();

    let revenue_row: (Option<rust_decimal::Decimal>,) =
        sqlx::query_as("SELECT SUM(total) FROM invoices WHERE status = 'paid'")
            .fetch_one(&state.db)
            .await
            .unwrap_or((None,));
    let revenue = revenue_row.0.unwrap_or_default();
    let profit = revenue - infrastructure_cost;

    // 3. Stripe Balance. Payments use the server's STRIPE_SECRET_KEY, so the balance does too
    // (there is no Stripe secret in `settings`).
    let mut stripe_balance = rust_decimal::Decimal::from(0);
    let stripe_key = state
        .config
        .stripe_secret_key
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty());
    if let Some(key) = stripe_key {
        if let Ok(client) = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(std::time::Duration::from_secs(5))
            .timeout(std::time::Duration::from_secs(10))
            .build()
        {
            if let Ok(resp) = client
                .get("https://api.stripe.com/v1/balance")
                .bearer_auth(key)
                .send()
                .await
            {
                if let Ok(json) = resp.json::<serde_json::Value>().await {
                    let eur_cents: i64 = json
                        .get("available")
                        .and_then(|a| a.as_array())
                        .map(|entries| {
                            entries
                                .iter()
                                .filter(|e| e.get("currency").and_then(|c| c.as_str()) == Some("eur"))
                                .filter_map(|e| e.get("amount").and_then(|a| a.as_i64()))
                                .sum()
                        })
                        .unwrap_or(0);
                    stripe_balance = rust_decimal::Decimal::new(eur_cents, 2);
                }
            }
        }
    }

    // 4. Revenue per month (aggregated over the last 6-12 months)
    let rev_months_query = sqlx::query_as::<_, (Option<String>, Option<rust_decimal::Decimal>)>(
        "SELECT to_char(date_trunc('month', paid_at), 'YYYY-MM') as month, SUM(total) as revenue 
         FROM invoices 
         WHERE status = 'paid' AND paid_at >= now() - interval '6 months' 
         GROUP BY month 
         ORDER BY month ASC",
    )
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    let mut revenue_per_month = Vec::new();
    for row in rev_months_query {
        if let (Some(m), Some(r)) = row {
            revenue_per_month.push(MonthlyRevenue {
                month: m,
                revenue: r,
            });
        }
    }

    // 6. Spent per Client (top clients by total paid)
    let top_clients_query =
        sqlx::query_as::<_, (uuid::Uuid, String, Option<rust_decimal::Decimal>)>(
            "SELECT c.id, c.name, SUM(i.total) as total_spent 
         FROM customers c 
         JOIN invoices i ON c.id = i.customer_id 
         WHERE i.status = 'paid' 
         GROUP BY c.id, c.name 
         ORDER BY total_spent DESC 
         LIMIT 5",
        )
        .fetch_all(&state.db)
        .await
        .unwrap_or_default();

    let top_clients = top_clients_query
        .into_iter()
        .map(|c| ClientSpent {
            customer_id: c.0,
            name: c.1,
            total_spent: c.2.unwrap_or_default(),
        })
        .collect();

    // 7. Coupons used and loss
    let coupons_loss_row: (Option<rust_decimal::Decimal>,) =
        sqlx::query_as("SELECT SUM(discount_net) FROM coupon_redemptions WHERE status = 'applied'")
            .fetch_one(&state.db)
            .await
            .unwrap_or((None,));
    let coupons_loss = coupons_loss_row.0.unwrap_or_default();

    // 8. Top products with sales (count of active services per product)
    let top_products_query = sqlx::query_as::<_, (String, Option<i64>)>(
        "SELECT p.name, COUNT(s.id) as cnt 
         FROM products p 
         JOIN services s ON p.id = s.product_id 
         WHERE s.status = 'running' 
         GROUP BY p.id, p.name 
         ORDER BY cnt DESC 
         LIMIT 5",
    )
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    let top_products = top_products_query
        .into_iter()
        .map(|p| ProductSales {
            name: p.0,
            count: p.1.unwrap_or(0),
        })
        .collect();

    Ok(Json(ComprehensiveStats {
        unpaid_invoices: unpaid.0.unwrap_or(0),
        paid_invoices: paid.0.unwrap_or(0),
        revenue,
        profit,
        stripe_balance,
        revenue_per_month,
        infrastructure_cost,
        top_clients,
        coupons_loss,
        top_products,
    }))
}

#[utoipa::path(
    get,
    path = "/{id}/pdf",
    tag = "Admin Invoices",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Invoice ID")),
    responses(
        (status = 200, description = "Rendered PDF invoice", content_type = "application/pdf", body = Vec<u8>),
        (status = 404, description = "Invoice or customer not found", body = ErrorResponse)
    )
)]
pub(crate) async fn download_pdf(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Response, ApiError> {
    crate::require_permission!(auth, state, "invoices.view");
    let invoice: Invoice = sqlx::query_as("SELECT * FROM invoices WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or(ApiError::NotFound("invoice not found".into()))?;

    let customer_id = invoice
        .customer_id
        .ok_or_else(|| ApiError::NotFound("customer not found".into()))?;

    let customer: Customer = sqlx::query_as("SELECT * FROM customers WHERE id = $1")
        .bind(customer_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or(ApiError::NotFound("customer not found".into()))?;

    let line_items: Vec<InvoiceLineItem> = sqlx::query_as(
        "SELECT * FROM invoice_line_items WHERE invoice_id = $1 ORDER BY sort_order ASC, id ASC"
    )
    .bind(id)
    .fetch_all(&state.db)
    .await?;

    let tax_policy = crate::reliablesite_catalog::load_tax_policy(&state.db, &state.config).await;
    let pdf_bytes = crate::pdf::generate_invoice_pdf_with_tax_id(
        &invoice,
        &customer,
        &line_items,
        tax_policy.seller_tax_id.as_deref(),
    );
    let filename = format!("invoice-{}.pdf", invoice.invoice_number);

    let response = Response::builder()
        .header(header::CONTENT_TYPE, "application/pdf")
        .header(
            header::CONTENT_DISPOSITION,
            format!("inline; filename=\"{}\"", filename),
        )
        .body(Body::from(pdf_bytes))
        .map_err(|e| ApiError::Internal(e.to_string()))?;

    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gobd_invoice_status_transitions_and_delete_guards() {
        assert!(validate_invoice_update(&InvoiceStatus::Draft, Some(&InvoiceStatus::Pending), true, true).is_ok());
        assert!(validate_invoice_update(&InvoiceStatus::Draft, Some(&InvoiceStatus::Void), false, false).is_ok());
        assert!(validate_invoice_update(&InvoiceStatus::Draft, Some(&InvoiceStatus::Paid), false, false).is_err());

        assert!(validate_invoice_update(&InvoiceStatus::Pending, Some(&InvoiceStatus::Paid), false, false).is_ok());
        assert!(validate_invoice_update(&InvoiceStatus::Pending, None, false, true).is_err());
        assert!(validate_invoice_update(&InvoiceStatus::Pending, None, true, false).is_err());
        assert!(validate_invoice_update(&InvoiceStatus::Pending, Some(&InvoiceStatus::Draft), false, false).is_err());
        assert!(validate_invoice_update(&InvoiceStatus::Void, Some(&InvoiceStatus::Paid), false, false).is_err());
        assert!(validate_invoice_update(&InvoiceStatus::Paid, Some(&InvoiceStatus::Void), false, false).is_err());
        assert!(validate_invoice_update(&InvoiceStatus::Paid, None, true, false).is_err());

        assert!(ensure_invoice_deletable(&InvoiceStatus::Draft, false).is_ok());
        assert!(ensure_invoice_deletable(&InvoiceStatus::Draft, true).is_err());
        assert!(ensure_invoice_deletable(&InvoiceStatus::Pending, false).is_err());
        assert!(ensure_invoice_deletable(&InvoiceStatus::Paid, false).is_err());
        assert!(ensure_invoice_deletable(&InvoiceStatus::Void, false).is_err());
    }
}
