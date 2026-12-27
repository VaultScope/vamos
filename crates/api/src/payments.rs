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
        let noted = sqlx::query(
            r#"INSERT INTO activity_log (id, actor_id, actor_type, actor_name, category, action, target, detail)
               SELECT $1, customer_id, 'customer'::actor_type, 'Billing System', 'billing', 'service_resumed', id::text,
                      'Started "' || name || '" again after its invoice was paid'
               FROM services WHERE id = $2"#,
        )
        .bind(Uuid::now_v7())
        .bind(svc.id)
        .execute(&mut *sp)
        .await;
        if let Err(e) = noted {
            tracing::warn!(%invoice_id, service_id = %svc.id, error = %e, "could not record the reactivation");
            return Vec::new();
        }
        let provider = svc.provider.as_deref().unwrap_or_default();
        if svc.provider_resource_id.is_empty() || provider.is_empty() || provider == "manual" {
            continue;
        }
        // Unsuspend at the provider before starting so suspended servers accept power-on.
        let payload = serde_json::json!({
            "resource_id": svc.provider_resource_id,
            "action": "start",
            "unsuspend": true,
        });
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
    apply_paid_sftp_quota(tx, invoice_id).await;
    reactivate_paid_domain_addon(tx, invoice_id).await;
    crate::order_forms::after_invoice_paid(tx, invoice_id).await;
    crate::outbound_webhooks::queue_invoice_paid(tx, invoice_id, via).await;
}

/// A converted SFTP trial keeps its trial quota until its first invoice is paid (the renewal
/// job holds the upgrade back). Once paid, the service gets its plan's quota (the partner's
/// override, else the product's, else 150 GB) and SFTPGo is updated by a `modify` job.
///
/// Runs in a savepoint: a failure here is logged and never rolls back the payment itself.
pub async fn apply_paid_sftp_quota(tx: &mut Transaction<'_, Postgres>, invoice_id: Uuid) {
    let Ok(mut sp) = tx.begin().await else { return };
    let rows: Vec<(Uuid, Uuid, String, Option<String>, i32)> = match sqlx::query_as(
        "WITH target AS (
             SELECT s.id, GREATEST(COALESCE(part.quota_gb_override, p.quota_gb, 150), 1) AS gb
             FROM services s
             JOIN products p ON p.id = s.product_id
             LEFT JOIN partners part ON part.id = s.partner_id
             WHERE p.category = 'sftp'
               AND NOT s.is_trial
               AND s.id IN (SELECT li.service_id FROM invoice_line_items li WHERE li.invoice_id = $1 AND li.service_id IS NOT NULL)
               AND EXISTS (SELECT 1 FROM invoices i WHERE i.id = $1 AND i.status = 'paid'::invoice_status))
         UPDATE services s SET quota_gb = t.gb, updated_at = now()
         FROM target t
         WHERE s.id = t.id AND COALESCE(s.quota_gb, 0) < t.gb
         RETURNING s.id, s.customer_id, s.provider_resource_id,
                   (SELECT p.provider FROM products p WHERE p.id = s.product_id), t.gb",
    )
    .bind(invoice_id)
    .fetch_all(&mut *sp)
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!(%invoice_id, error = %e, "could not apply the paid SFTP quota");
            return;
        }
    };
    for (service_id, customer_id, resource_id, provider, gb) in &rows {
        let Some(provider) = provider.as_deref().filter(|p| !p.is_empty() && *p != "manual") else { continue };
        if resource_id.is_empty() {
            continue;
        }
        let quota_size = (*gb as u64).saturating_mul(1024 * 1024 * 1024);
        let payload = serde_json::json!({
            "resource_id": resource_id,
            "provider_resource_id": resource_id,
            "quota_size": quota_size,
        });
        if let Err(e) = sqlx::query(
            "INSERT INTO jobs (id, task, target_api, customer_id, service_id, request_payload, scheduled_at)
             VALUES ($1, 'modify', $2, $3, $4, $5, now())",
        )
        .bind(Uuid::now_v7())
        .bind(provider)
        .bind(customer_id)
        .bind(service_id)
        .bind(payload)
        .execute(&mut *sp)
        .await
        {
            tracing::warn!(%invoice_id, %service_id, error = %e, "could not queue the SFTP quota upgrade");
            return;
        }
    }
    if let Err(e) = sp.commit().await {
        tracing::warn!(%invoice_id, error = %e, "could not commit the SFTP quota upgrade");
        return;
    }
    for (service_id, _, _, _, gb) in &rows {
        tracing::info!(%invoice_id, %service_id, quota_gb = gb, "SFTP quota raised to the paid plan");
    }
}

/// The billing job suspends the account's Domain Add-On when its renewal invoice goes overdue.
/// Paying that invoice brings it back (unless another add-on invoice is still overdue); the
/// next billing run then renews it as usual.
///
/// Runs in a savepoint: a failure here is logged and never rolls back the payment itself.
pub async fn reactivate_paid_domain_addon(tx: &mut Transaction<'_, Postgres>, invoice_id: Uuid) {
    let Ok(mut sp) = tx.begin().await else { return };
    let reactivated: Result<Vec<(Uuid,)>, sqlx::Error> = sqlx::query_as(
        "UPDATE ocd_domain_addons a
         SET status = 'active', updated_at = now()
         FROM invoices paid
         WHERE paid.id = $1
           AND paid.status = 'paid'::invoice_status
           AND paid.notes LIKE '%OCD Domain & Subdomain Add-On%'
           AND a.customer_id = paid.customer_id
           AND LOWER(a.status) = 'suspended'
           AND NOT EXISTS (
               SELECT 1 FROM invoices o
               WHERE o.customer_id = a.customer_id
                 AND o.id <> paid.id
                 AND o.status IN ('pending'::invoice_status, 'overdue'::invoice_status)
                 AND o.due_date < CURRENT_DATE
                 AND o.notes LIKE '%OCD Domain & Subdomain Add-On%')
         RETURNING a.id",
    )
    .bind(invoice_id)
    .fetch_all(&mut *sp)
    .await;
    match reactivated {
        Ok(rows) => {
            if let Err(e) = sp.commit().await {
                tracing::warn!(%invoice_id, error = %e, "could not commit Domain Add-On reactivation");
                return;
            }
            for (id,) in rows {
                tracing::info!(%invoice_id, addon_id = %id, "Domain Add-On reactivated after its invoice was paid");
            }
        }
        Err(e) => tracing::warn!(%invoice_id, error = %e, "could not reactivate the Domain Add-On after payment"),
    }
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
