//! What happens after an invoice is paid, whichever way it was paid (Stripe webhook, card
//! confirmation in the dashboard, or staff marking it paid).

use sqlx::{Acquire, Postgres, Transaction};
use uuid::Uuid;

use crate::state::AppState;

/// A service brought back by a payment.
#[derive(Debug, sqlx::FromRow)]
pub struct Reactivated {
    pub id: Uuid,
    pub customer_id: Uuid,
    pub provider_resource_id: String,
    pub provider: Option<String>,
}

/// Brings back services the billing job suspended for non-payment once `invoice_id` is paid,
/// unless another invoice for the same service is still overdue. Services suspended by staff
/// are never touched. Each reactivated service gets a power-on job.
///
/// Runs in a savepoint: a failure here is logged and never rolls back the payment itself.
pub async fn reactivate_paid_services(tx: &mut Transaction<'_, Postgres>, invoice_id: Uuid) -> Vec<Reactivated> {
    let Ok(mut sp) = tx.begin().await else { return Vec::new() };
    let rows: Vec<Reactivated> = match sqlx::query_as(
        "UPDATE services s
         SET status = 'running'::service_status, suspended_for_nonpayment = false, updated_at = now()
         WHERE s.status = 'suspended'::service_status
           AND s.suspended_for_nonpayment
           AND s.id IN (SELECT li.service_id FROM invoice_line_items li WHERE li.invoice_id = $1 AND li.service_id IS NOT NULL)
           AND EXISTS (SELECT 1 FROM invoices i WHERE i.id = $1 AND i.status = 'paid'::invoice_status)
           AND NOT EXISTS (
               SELECT 1 FROM invoice_line_items li
               JOIN invoices i ON i.id = li.invoice_id
               WHERE li.service_id = s.id AND i.id <> $1 AND i.status = 'overdue'::invoice_status)
         RETURNING s.id, s.customer_id, s.provider_resource_id,
                   (SELECT p.provider FROM products p WHERE p.id = s.product_id) AS provider",
    )
    .bind(invoice_id)
    .fetch_all(&mut *sp)
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!(%invoice_id, error = %e, "could not reactivate services after payment");
            return Vec::new();
        }
    };

    for svc in &rows {
        let provider = svc.provider.as_deref().unwrap_or_default();
        if svc.provider_resource_id.is_empty() || provider.is_empty() || provider == "manual" {
            continue;
        }
        let payload = serde_json::json!({ "resource_id": svc.provider_resource_id, "action": "start" });
        if let Err(e) = sqlx::query(
            "INSERT INTO jobs (id, task, target_api, customer_id, service_id, request_payload, scheduled_at)
             VALUES ($1, 'power_action', $2, $3, $4, $5, now())",
        )
        .bind(Uuid::now_v7())
        .bind(provider)
        .bind(svc.customer_id)
        .bind(svc.id)
        .bind(payload)
        .execute(&mut *sp)
        .await
        {
            tracing::warn!(%invoice_id, service_id = %svc.id, error = %e, "could not queue power-on after payment");
            return Vec::new();
        }
    }

    if let Err(e) = sp.commit().await {
        tracing::warn!(%invoice_id, error = %e, "could not commit reactivation after payment");
        return Vec::new();
    }
    for svc in &rows {
        tracing::info!(%invoice_id, service_id = %svc.id, "service reactivated after overdue invoice was paid");
    }
    rows
}

/// Everything that follows a payment, inside the transaction that marked the invoice paid.
pub async fn after_invoice_paid(tx: &mut Transaction<'_, Postgres>, invoice_id: Uuid, via: &str) {
    reactivate_paid_services(tx, invoice_id).await;
    crate::outbound_webhooks::queue_invoice_paid(tx, invoice_id, via).await;
}

/// [`after_invoice_paid`] for code paths that already committed the payment.
pub fn spawn_after_invoice_paid(state: &AppState, invoice_id: Uuid, via: &'static str) {
    let pool = state.db.clone();
    tokio::spawn(async move {
        if let Ok(mut tx) = pool.begin().await {
            after_invoice_paid(&mut tx, invoice_id, via).await;
            if let Err(e) = tx.commit().await {
                tracing::warn!(%invoice_id, error = %e, "could not commit post-payment work");
            }
        }
    });
}
