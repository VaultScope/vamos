use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use sqlx::PgPool;
use tokio::sync::watch;
use tracing::{error, info};
use uuid::Uuid;

#[async_trait::async_trait]
pub trait BillingNotifier: Send + Sync {
    async fn on_upcoming_renewal_7d(
        &self,
        service_id: Uuid,
        customer_id: Uuid,
        service_name: &str,
        price: rust_decimal::Decimal,
        due_date: &str,
    );
    async fn on_invoice_created(&self, invoice_id: Uuid);
    async fn on_invoice_payment_warning(&self, invoice_id: Uuid, is_overdue: bool);
    /// A service was suspended because `invoice_id` stayed unpaid past the grace period.
    async fn on_service_suspended_for_nonpayment(&self, _service_id: Uuid, _invoice_id: Uuid) {}
    /// A service was terminated at the end of its period because the customer cancelled it.
    async fn on_service_terminated(&self, _service_id: Uuid) {}
}

#[derive(sqlx::FromRow)]
#[allow(dead_code)]
struct RenewalRow {
    id: Uuid,
    customer_id: Uuid,
    price: rust_decimal::Decimal,
    name: String,
    provider_resource_id: String,
    cancel_at_period_end: bool,
    product_category: String,
    provider: String,
    product_price: rust_decimal::Decimal,
    product_billing_cycle: String,
    partner_id: Option<Uuid>,
    product_quota_gb: Option<i32>,
    partner_quota_gb_override: Option<i32>,
    is_trial: bool,
    config: serde_json::Value,
    coupon_id: Option<Uuid>,
    coupon_code: Option<String>,
    coupon_discount_type: Option<vaultscope_db::models::CouponDiscountType>,
    coupon_discount_value: Option<rust_decimal::Decimal>,
    coupon_cycles_remaining: Option<i32>,
}

/// The discount a renewal of `price` gets from the coupon stored on the service, if any is
/// left (`cycles_remaining` NULL = forever).
fn renewal_discount(row: &RenewalRow, price: rust_decimal::Decimal) -> rust_decimal::Decimal {
    match (&row.coupon_discount_type, row.coupon_discount_value) {
        (Some(kind), Some(value)) if row.coupon_cycles_remaining.is_none_or(|n| n > 0) => {
            vaultscope_db::coupon_math::discount_for(kind, value, price)
        }
        _ => rust_decimal::Decimal::ZERO,
    }
}

#[derive(sqlx::FromRow)]
struct UpcomingRenewalRow {
    id: Uuid,
    customer_id: Uuid,
    name: String,
    price: rust_decimal::Decimal,
    next_due: chrono::DateTime<Utc>,
}

#[derive(sqlx::FromRow)]
struct PendingInvoiceDueRow {
    id: Uuid,
    invoice_number: String,
    customer_id: Option<Uuid>,
    total: rust_decimal::Decimal,
}

pub struct BillingRunner {
    pool: PgPool,
    poll_interval: Duration,
    notifier: Option<Arc<dyn BillingNotifier>>,
}

impl BillingRunner {
    pub fn new(pool: PgPool, poll_interval: Duration) -> Self {
        Self {
            pool,
            poll_interval,
            notifier: None,
        }
    }

    pub fn with_notifier(mut self, notifier: Arc<dyn BillingNotifier>) -> Self {
        self.notifier = Some(notifier);
        self
    }

    pub async fn run(self, mut shutdown: watch::Receiver<bool>) {
        info!("billing runner started, polling every {:?}", self.poll_interval);

        // Run an initial cycle shortly after startup so pending reminders/overdue invoices are handled promptly.
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(5)) => {
                self.run_cycle().await;
            }
            _ = shutdown.changed() => {
                info!("billing runner shutting down");
                return;
            }
        }

        loop {
            tokio::select! {
                _ = tokio::time::sleep(self.poll_interval) => {
                    self.run_cycle().await;
                }
                _ = shutdown.changed() => {
                    info!("billing runner shutting down");
                    break;
                }
            }
        }
    }

    async fn run_cycle(&self) {
        if let Err(e) = self.process_upcoming_7d_warnings().await {
            error!("billing runner process_upcoming_7d_warnings error: {}", e);
        }
        if let Err(e) = self.process_overdue_invoices().await {
            error!("billing runner process_overdue_invoices error: {}", e);
        }
        if let Err(e) = self.process_renewals().await {
            error!("billing runner process_renewals error: {}", e);
        }
    }

    async fn process_upcoming_7d_warnings(&self) -> Result<(), sqlx::Error> {
        let upcoming_services: Vec<UpcomingRenewalRow> = sqlx::query_as(
            r#"
            SELECT s.id, s.customer_id, s.name,
                   -- The amount of the coming renewal, after a coupon the service still has.
                   CASE WHEN s.coupon_discount_type IS NOT NULL
                             AND (s.coupon_cycles_remaining IS NULL OR s.coupon_cycles_remaining > 0)
                        THEN GREATEST(0, s.price - LEAST(s.price,
                             CASE WHEN s.coupon_discount_type = 'percentage'
                                  THEN ROUND(s.price * s.coupon_discount_value / 100, 2)
                                  ELSE s.coupon_discount_value END))
                        ELSE s.price END AS price,
                   s.next_due
            FROM services s
            WHERE s.status = 'running'
              AND s.cancel_at_period_end = false
              AND s.price > 0
              AND s.next_due IS NOT NULL
              AND s.next_due > now()
              AND s.next_due <= now() + interval '7 days'
              AND NOT EXISTS (
                  SELECT 1 FROM activity_log al
                  WHERE al.action = 'upcoming_payment_7d_notice'
                    AND al.target = s.id::text
                    AND al.created_at >= now() - interval '10 days'
              )
            "#,
        )
        .fetch_all(&self.pool)
        .await?;

        for row in upcoming_services {
            if row.price <= rust_decimal::Decimal::ZERO {
                // Fully covered by a coupon: nothing to pay, so no reminder.
                continue;
            }
            let due_str = row.next_due.format("%Y-%m-%d").to_string();
            let detail = format!(
                "Upcoming payment reminder (7d) sent for {} (due {})",
                row.name, due_str
            );
            sqlx::query(
                r#"INSERT INTO activity_log (id, actor_id, actor_type, actor_name, category, action, target, detail, created_at)
                   VALUES ($1, $2, 'system'::actor_type, 'Billing System', 'billing', 'upcoming_payment_7d_notice', $3, $4, now())"#,
            )
            .bind(Uuid::now_v7())
            .bind(row.customer_id)
            .bind(row.id.to_string())
            .bind(&detail)
            .execute(&self.pool)
            .await?;

            if let Some(ref notifier) = self.notifier {
                notifier
                    .on_upcoming_renewal_7d(row.id, row.customer_id, &row.name, row.price, &due_str)
                    .await;
            }
        }

        let upcoming_invoices: Vec<PendingInvoiceDueRow> = sqlx::query_as(
            r#"
            SELECT id, invoice_number, customer_id, total
            FROM invoices
            WHERE status = 'pending'::invoice_status
              AND due_date >= CURRENT_DATE
              AND due_date <= CURRENT_DATE + 7
              AND NOT EXISTS (
                  SELECT 1 FROM activity_log al
                  WHERE al.action = 'invoice_due_7d_warning'
                    AND al.target = invoice_number
                    AND al.created_at >= now() - interval '10 days'
              )
            "#,
        )
        .fetch_all(&self.pool)
        .await?;

        for inv in upcoming_invoices {
            let detail = format!(
                "Payment reminder sent for open invoice {} (€{:.2})",
                inv.invoice_number, inv.total
            );
            sqlx::query(
                r#"INSERT INTO activity_log (id, actor_id, actor_type, actor_name, category, action, target, detail, created_at)
                   VALUES ($1, $2, 'system'::actor_type, 'Billing System', 'billing', 'invoice_due_7d_warning', $3, $4, now())"#,
            )
            .bind(Uuid::now_v7())
            .bind(inv.customer_id)
            .bind(&inv.invoice_number)
            .bind(&detail)
            .execute(&self.pool)
            .await?;

            if let Some(ref notifier) = self.notifier {
                notifier.on_invoice_payment_warning(inv.id, false).await;
            }
        }

        Ok(())
    }

    async fn process_overdue_invoices(&self) -> Result<(), sqlx::Error> {
        let overdue: Vec<PendingInvoiceDueRow> = sqlx::query_as(
            r#"
            UPDATE invoices
            SET status = 'overdue'::invoice_status, updated_at = now()
            WHERE status = 'pending'::invoice_status AND due_date < CURRENT_DATE
            RETURNING id, invoice_number, customer_id, total
            "#,
        )
        .fetch_all(&self.pool)
        .await?;

        for inv in overdue {
            let detail = format!(
                "Invoice {} marked overdue (€{:.2}) — payment required",
                inv.invoice_number, inv.total
            );
            sqlx::query(
                r#"INSERT INTO activity_log (id, actor_id, actor_type, actor_name, category, action, target, detail, created_at)
                   VALUES ($1, $2, 'system'::actor_type, 'Billing System', 'billing', 'invoice_overdue', $3, $4, now())"#,
            )
            .bind(Uuid::now_v7())
            .bind(inv.customer_id)
            .bind(&inv.invoice_number)
            .bind(&detail)
            .execute(&self.pool)
            .await?;

            if let Some(ref notifier) = self.notifier {
                notifier.on_invoice_payment_warning(inv.id, true).await;
            }
        }

        Ok(())
    }

    /// Suspends running services and active OCD domain add-ons whose renewal invoices are
    /// overdue past the grace period, independent of `next_due <= now()` (since `next_due`
    /// advances when a renewal invoice is issued).
    pub async fn process_overdue_suspensions(&self) -> Result<(), sqlx::Error> {
        let policy = SuspensionPolicy::load(&self.pool).await;
        if policy.auto_suspend {
            #[derive(sqlx::FromRow)]
            struct OverdueServiceRow {
                id: Uuid,
                customer_id: Uuid,
                provider_resource_id: String,
                provider: String,
            }

            let mut seen: HashSet<Uuid> = HashSet::new();
            loop {
                let mut tx = self.pool.begin().await?;
                let skip_ids: Vec<Uuid> = seen.iter().copied().collect();
                let candidate: Option<OverdueServiceRow> = sqlx::query_as(
                    r#"
                    SELECT s.id, s.customer_id, s.provider_resource_id, p.provider
                    FROM services s
                    JOIN products p ON s.product_id = p.id
                    WHERE s.status = 'running'::service_status
                      AND NOT (s.id = ANY($1))
                      AND EXISTS (
                          SELECT 1
                          FROM invoice_line_items ili
                          JOIN invoices i ON i.id = ili.invoice_id
                          WHERE ili.service_id = s.id
                            AND i.status = 'overdue'::invoice_status
                            AND i.due_date < CURRENT_DATE - $2::int
                      )
                    ORDER BY s.id ASC
                    LIMIT 1
                    FOR UPDATE OF s SKIP LOCKED
                    "#,
                )
                .bind(&skip_ids)
                .bind(policy.grace_days)
                .fetch_optional(&mut *tx)
                .await?;

                let Some(row) = candidate else {
                    let _ = tx.rollback().await;
                    break;
                };
                seen.insert(row.id);

                // Re-lock the overdue invoice row so concurrent payment marking it paid serializes cleanly.
                let still_overdue: Option<Uuid> = sqlx::query_scalar(
                    r#"
                    SELECT i.id
                    FROM invoice_line_items ili
                    JOIN invoices i ON i.id = ili.invoice_id
                    WHERE ili.service_id = $1
                      AND i.status = 'overdue'::invoice_status
                      AND i.due_date < CURRENT_DATE - $2::int
                    LIMIT 1
                    FOR UPDATE OF i
                    "#,
                )
                .bind(row.id)
                .bind(policy.grace_days)
                .fetch_optional(&mut *tx)
                .await?;

                if still_overdue.is_none() {
                    let _ = tx.rollback().await;
                    continue;
                }

                tracing::warn!(
                    grace_days = policy.grace_days,
                    "service {} has an overdue invoice past grace period; suspending immediately",
                    row.id
                );
                sqlx::query(
                    "UPDATE services SET status = 'suspended'::service_status, suspended_for_nonpayment = true, updated_at = now() WHERE id = $1",
                )
                .bind(row.id)
                .execute(&mut *tx)
                .await?;
                sqlx::query(
                    r#"INSERT INTO activity_log (id, actor_id, actor_type, actor_name, category, action, target, detail, created_at)
                       SELECT $1, customer_id, 'system'::actor_type, 'Billing System', 'billing', 'service_paused', id::text,
                              'Paused "' || name || '" because its invoice is overdue', now()
                       FROM services WHERE id = $2"#,
                )
                .bind(Uuid::now_v7())
                .bind(row.id)
                .execute(&mut *tx)
                .await?;

                if !row.provider_resource_id.is_empty() {
                    let stop_already_queued: bool = sqlx::query_scalar(
                        r#"
                        SELECT EXISTS (
                            SELECT 1 FROM jobs
                            WHERE service_id = $1
                              AND task = 'power_action'
                              AND COALESCE(request_payload->>'action', '') = 'stop'
                              AND status IN ('queued'::job_status, 'in_progress'::job_status)
                        )
                        "#,
                    )
                    .bind(row.id)
                    .fetch_one(&mut *tx)
                    .await?;

                    if !stop_already_queued {
                        let job_id = Uuid::now_v7();
                        let stop_payload = serde_json::json!({
                            "resource_id": row.provider_resource_id,
                            "action": "stop",
                            // Also suspend at the provider so the customer cannot restart it.
                            "suspend": true,
                        });
                        sqlx::query(
                            r#"
                            INSERT INTO jobs (id, task, target_api, customer_id, service_id, request_payload, scheduled_at)
                            VALUES ($1, 'power_action', $2, $3, $4, $5, now())
                            "#,
                        )
                        .bind(job_id)
                        .bind(&row.provider)
                        .bind(row.customer_id)
                        .bind(row.id)
                        .bind(stop_payload)
                        .execute(&mut *tx)
                        .await?;
                    }
                }

                tx.commit().await?;
                if let (Some(notifier), Some(invoice_id)) = (&self.notifier, still_overdue) {
                    notifier.on_service_suspended_for_nonpayment(row.id, invoice_id).await;
                }
            }
        }

        // Also suspend active OCD domain add-ons with overdue unpaid add-on invoices
        // independent of `next_due`.
        sqlx::query(
            r#"
            UPDATE ocd_domain_addons a
            SET status = 'suspended', updated_at = now()
            WHERE a.status = 'active'
              AND EXISTS (
                  SELECT 1 FROM invoices i
                  WHERE i.customer_id = a.customer_id
                    AND i.status = 'overdue'::invoice_status
                    AND i.due_date < CURRENT_DATE - $1::int
                    AND i.notes LIKE '%OCD Domain & Subdomain Add-On%'
              )
            "#,
        )
        .bind(policy.grace_days)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    pub async fn process_renewals(&self) -> Result<(), sqlx::Error> {
        self.process_overdue_suspensions().await?;

        let mut seen_ids: HashSet<Uuid> = HashSet::new();
        let policy = SuspensionPolicy::load(&self.pool).await;

        loop {
            let mut tx = self.pool.begin().await?;
            let skip_ids: Vec<Uuid> = seen_ids.iter().copied().collect();

            let row: Option<RenewalRow> = sqlx::query_as(
                r#"
                SELECT 
                    s.id, s.customer_id, s.price, s.name, s.provider_resource_id, s.cancel_at_period_end,
                    s.is_trial, s.partner_id, s.config,
                    s.coupon_id, s.coupon_code, s.coupon_discount_type, s.coupon_discount_value,
                    s.coupon_cycles_remaining,
                    p.category as product_category, p.provider, p.price as product_price,
                    p.quota_gb as product_quota_gb,
                    p.billing_cycle::text AS product_billing_cycle,
                    part.quota_gb_override as partner_quota_gb_override
                FROM services s
                JOIN products p ON s.product_id = p.id
                LEFT JOIN partners part ON s.partner_id = part.id
                WHERE s.status = 'running'
                  AND s.next_due <= now()
                  AND p.billing_cycle <> 'one_time'::billing_cycle
                  AND NOT (s.id = ANY($1))
                ORDER BY s.next_due ASC, s.id ASC
                LIMIT 1
                FOR UPDATE OF s SKIP LOCKED
                "#,
            )
            .bind(&skip_ids)
            .fetch_optional(&mut *tx)
            .await?;

            let Some(row) = row else {
                let _ = tx.rollback().await;
                break;
            };
            seen_ids.insert(row.id);

            info!("processing renewal for service {}", row.id);

            if row.cancel_at_period_end {
                info!("service {} is marked for cancellation at period end; terminating", row.id);
                sqlx::query("UPDATE services SET status = 'terminated' WHERE id = $1")
                    .bind(row.id)
                    .execute(&mut *tx)
                    .await?;

                // The delete job also removes the subdomains' DNS records, so none are left behind.
                let removed: Vec<(String, Option<String>)> = sqlx::query_as(
                    "DELETE FROM ocd_domains WHERE service_id = $1 AND domain_type = 'vaultscope_subdomain'
                     RETURNING domain, cloudflare_record_id",
                )
                .bind(row.id)
                .fetch_all(&mut *tx)
                .await?;
                sqlx::query("DELETE FROM ocd_domains WHERE service_id = $1")
                    .bind(row.id)
                    .execute(&mut *tx)
                    .await?;

                if !row.provider_resource_id.is_empty() {
                    let job_id = Uuid::now_v7();
                    let dns_records: Vec<serde_json::Value> = removed
                        .iter()
                        .map(|(d, r)| serde_json::json!({ "domain": d, "record_id": r }))
                        .collect();
                    let payload = serde_json::json!({
                        "resource_id": row.provider_resource_id,
                        "dns_records": dns_records,
                    });

                    sqlx::query(
                        r#"
                        INSERT INTO jobs (id, task, target_api, customer_id, service_id, request_payload, scheduled_at)
                        VALUES ($1, 'delete', $2, $3, $4, $5, now())
                        "#
                    )
                    .bind(job_id)
                    .bind(&row.provider)
                    .bind(row.customer_id)
                    .bind(row.id)
                    .bind(payload)
                    .execute(&mut *tx)
                    .await?;
                }

                tx.commit().await?;
                info!("service {} terminated due to scheduled cancellation", row.id);
                if let Some(ref notifier) = self.notifier {
                    notifier.on_service_terminated(row.id).await;
                }
                continue;
            }

            // Enforce non-payment suspension: lock any overdue invoice rows > 7 days so a concurrent
            // payment marking the invoice paid serializes cleanly against suspension.
            let severely_overdue_invoice: Option<Uuid> = sqlx::query_scalar(
                r#"
                SELECT i.id
                FROM invoice_line_items ili
                JOIN invoices i ON i.id = ili.invoice_id
                WHERE ili.service_id = $1
                  AND i.status = 'overdue'::invoice_status
                  AND i.due_date < CURRENT_DATE - $2::int
                LIMIT 1
                FOR UPDATE OF i
                "#,
            )
            .bind(row.id)
            .bind(policy.grace_days)
            .fetch_optional(&mut *tx)
            .await?;

            if severely_overdue_invoice.is_some() && policy.auto_suspend {
                tracing::warn!(grace_days = policy.grace_days, "service {} has an invoice past the grace period; suspending service", row.id);
                sqlx::query(
                    "UPDATE services SET status = 'suspended'::service_status, suspended_for_nonpayment = true, updated_at = now() WHERE id = $1",
                )
                    .bind(row.id)
                    .execute(&mut *tx)
                    .await?;

                if !row.provider_resource_id.is_empty() {
                    let stop_already_queued: bool = sqlx::query_scalar(
                        r#"
                        SELECT EXISTS (
                            SELECT 1 FROM jobs
                            WHERE service_id = $1
                              AND task = 'power_action'
                              AND COALESCE(request_payload->>'action', '') = 'stop'
                              AND status IN ('queued'::job_status, 'in_progress'::job_status)
                        )
                        "#,
                    )
                    .bind(row.id)
                    .fetch_one(&mut *tx)
                    .await?;

                    if !stop_already_queued {
                        let job_id = Uuid::now_v7();
                        let stop_payload = serde_json::json!({
                            "resource_id": row.provider_resource_id,
                            "action": "stop",
                            // Also suspend at the provider so the customer cannot restart it.
                            "suspend": true,
                        });
                        sqlx::query(
                            r#"
                            INSERT INTO jobs (id, task, target_api, customer_id, service_id, request_payload, scheduled_at)
                            VALUES ($1, 'power_action', $2, $3, $4, $5, now())
                            "#,
                        )
                        .bind(job_id)
                        .bind(&row.provider)
                        .bind(row.customer_id)
                        .bind(row.id)
                        .bind(stop_payload)
                        .execute(&mut *tx)
                        .await?;
                    }
                }

                tx.commit().await?;
                if let (Some(notifier), Some(invoice_id)) = (&self.notifier, severely_overdue_invoice) {
                    notifier.on_service_suspended_for_nonpayment(row.id, invoice_id).await;
                }
                continue;
            }

            let mut price = row.price;
            let mut sftp_upgrade = false;
            // What was chosen in the order form is free during a trial, and paid from now on.
            let form_extra: rust_decimal::Decimal = row
                .config
                .pointer("/order_form/recurring")
                .and_then(|v| v.as_str())
                .and_then(|s| s.parse().ok())
                .unwrap_or_default();

            if row.is_trial {
                if row.product_category == "sftp" {
                    price = if row.product_price > rust_decimal::Decimal::ZERO {
                        row.product_price
                    } else {
                        rust_decimal::Decimal::new(1200, 2)
                    } + form_extra;
                    sftp_upgrade = true;
                    info!("service {} (sftp trial) upgrading to paid plan", row.id);
                } else if price <= rust_decimal::Decimal::ZERO && row.product_price > rust_decimal::Decimal::ZERO {
                    price = row.product_price + form_extra;
                    info!("service {} trial ended, upgrading to regular price €{}", row.id, price);
                } else {
                    info!("service {} trial period completed", row.id);
                }
            } else if row.product_category == "sftp" && price == rust_decimal::Decimal::ZERO {
                // Legacy fallback: SFTP trial expired, renew at product price or 12.00 EUR
                price = if row.product_price > rust_decimal::Decimal::ZERO {
                    row.product_price
                } else {
                    rust_decimal::Decimal::new(1200, 2)
                };
                sftp_upgrade = true;
                info!("service {} (sftp trial) upgrading to paid plan", row.id);
            }

            let mut created_invoice_id: Option<Uuid> = None;
            let discount = if price > rust_decimal::Decimal::ZERO {
                renewal_discount(&row, price)
            } else {
                rust_decimal::Decimal::ZERO
            };
            let coupon_used = discount > rust_decimal::Decimal::ZERO;
            if price - discount > rust_decimal::Decimal::ZERO {
                let setting_rows: Vec<(String, serde_json::Value)> = sqlx::query_as(
                    "SELECT key, value FROM settings WHERE key IN ('taxMode', 'defaultTaxRate', 'tax_rate_percent')",
                )
                .fetch_all(&mut *tx)
                .await?;

                let mut tax_mode: Option<String> = None;
                let mut tax_rate_override: Option<rust_decimal::Decimal> = None;
                for (k, v) in setting_rows {
                    match k.as_str() {
                        "taxMode" => {
                            if let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                                tax_mode = Some(s.to_string());
                            }
                        }
                        "defaultTaxRate" | "tax_rate_percent" => {
                            let parsed = if let Some(s) = v.as_str() {
                                s.trim().parse::<rust_decimal::Decimal>().ok()
                            } else if let Some(n) = v.as_f64() {
                                rust_decimal::Decimal::try_from(n).ok()
                            } else {
                                v.as_i64().map(rust_decimal::Decimal::from)
                            };
                            if let Some(d) = parsed.filter(|d| {
                                *d >= rust_decimal::Decimal::ZERO
                                    && *d <= rust_decimal::Decimal::from(100)
                            }) {
                                tax_rate_override = Some(d.round_dp(2));
                            }
                        }
                        _ => {}
                    }
                }

                // Safe fallback: Kleinunternehmerregelung (§ 19 UStG, 0%) unless explicit standard tax rate configured
                let tax_rate_pct = if tax_mode
                    .as_deref()
                    .is_some_and(|m| m.eq_ignore_ascii_case("small_business"))
                {
                    rust_decimal::Decimal::ZERO
                } else {
                    tax_rate_override.unwrap_or(rust_decimal::Decimal::ZERO)
                };

                let quantity: i32 = 1;
                let subtotal = (price * rust_decimal::Decimal::from(quantity) - discount).round_dp(2);
                let tax_amount = (subtotal * (tax_rate_pct / rust_decimal::Decimal::from(100))).round_dp(2);
                let total = (subtotal + tax_amount).round_dp(2);

                let invoice_id = Uuid::now_v7();
                let seq_num: i64 = sqlx::query_scalar("SELECT nextval('invoice_number_seq')")
                    .fetch_one(&mut *tx)
                    .await?;
                let invoice_number = format!(
                    "INV-{}-{:06}",
                    Utc::now().format("%Y%m"),
                    seq_num
                );
                let issue_date = Utc::now().naive_utc().date();
                let due_date = issue_date + chrono::Days::new(14); // 14 days due

                sqlx::query(
                    r#"
                    INSERT INTO invoices (id, invoice_number, customer_id, status, subtotal, tax_rate, tax_amount, total, issue_date, due_date)
                    VALUES ($1, $2, $3, 'pending', $4, $5, $6, $7, $8, $9)
                    "#
                )
                .bind(invoice_id)
                .bind(&invoice_number)
                .bind(row.customer_id)
                .bind(subtotal)
                .bind(tax_rate_pct)
                .bind(tax_amount)
                .bind(total)
                .bind(issue_date)
                .bind(due_date)
                .execute(&mut *tx)
                .await?;

                vaultscope_db::billing::keep_address(&mut *tx, invoice_id).await?;

                let line_item_id = Uuid::now_v7();
                let desc = format!("Renewal for {}", row.name);
                sqlx::query(
                    r#"
                    INSERT INTO invoice_line_items (id, invoice_id, description, quantity, unit_price, total, service_id, sort_order)
                    VALUES ($1, $2, $3, $4, $5, $6, $7, 1)
                    "#
                )
                .bind(line_item_id)
                .bind(invoice_id)
                .bind(&desc)
                .bind(quantity)
                .bind(price)
                .bind(price.round_dp(2))
                .bind(row.id)
                .execute(&mut *tx)
                .await?;

                if coupon_used {
                    let code = row.coupon_code.clone().unwrap_or_default();
                    let desc = match (&row.coupon_discount_type, row.coupon_discount_value) {
                        (Some(vaultscope_db::models::CouponDiscountType::Percentage), Some(v)) => {
                            format!("Discount ({code}, {}%)", v.normalize())
                        }
                        _ => format!("Discount ({code})"),
                    };
                    sqlx::query(
                        r#"
                        INSERT INTO invoice_line_items (id, invoice_id, description, quantity, unit_price, total, service_id, sort_order)
                        VALUES ($1, $2, $3, 1, $4, $4, $5, 900)
                        "#
                    )
                    .bind(Uuid::now_v7())
                    .bind(invoice_id)
                    .bind(desc)
                    .bind(-discount)
                    .bind(row.id)
                    .execute(&mut *tx)
                    .await?;
                }

                created_invoice_id = Some(invoice_id);
            }

            if coupon_used {
                if let Some(coupon_id) = row.coupon_id {
                    sqlx::query(
                        r#"
                        INSERT INTO coupon_redemptions
                            (coupon_id, customer_id, service_id, invoice_id, code, kind, status, discount_net, applied_at)
                        VALUES ($1, $2, $3, $4, $5, 'renewal', 'applied', $6, now())
                        "#
                    )
                    .bind(coupon_id)
                    .bind(row.customer_id)
                    .bind(row.id)
                    .bind(created_invoice_id)
                    .bind(row.coupon_code.clone().unwrap_or_default())
                    .bind(discount)
                    .execute(&mut *tx)
                    .await?;
                }
                sqlx::query(
                    "UPDATE services SET coupon_cycles_remaining = coupon_cycles_remaining - 1
                      WHERE id = $1 AND coupon_cycles_remaining IS NOT NULL AND coupon_cycles_remaining > 0",
                )
                .bind(row.id)
                .execute(&mut *tx)
                .await?;
            }

            let renewal_days = if row.provider == "reliablesite" {
                row.config
                    .get("billing_cycle")
                    .or_else(|| {
                        row.config
                            .get("raw_response")
                            .and_then(|r| r.get("billingCycle").or_else(|| r.get("billing_cycle")))
                    })
                    .and_then(|v| v.as_str())
                    .and_then(vaultscope_connectors::reliablesite::OrderBillingCycle::from_str_loose)
                    .map(|c| c.period_days())
                    .unwrap_or(30)
            } else {
                // Use the product's billing cycle for non-ReliableSite providers.
                match row.product_billing_cycle.as_str() {
                    "yearly" => 365,
                    _ => 30,
                }
            };
            let next_due = Utc::now() + chrono::Duration::days(renewal_days);

            let target_quota_gb = row
                .partner_quota_gb_override
                .or(row.product_quota_gb)
                .unwrap_or(150)
                .max(1);

            // Only upgrade SFTP trial quota immediately if no pending invoice is awaiting payment
            let apply_quota_upgrade_now = sftp_upgrade && created_invoice_id.is_none();

            sqlx::query(
                r#"
                UPDATE services
                SET next_due = $1, price = $2, is_trial = false, trial_ends_at = NULL, quota_gb = CASE WHEN $3::boolean THEN $4 ELSE quota_gb END
                WHERE id = $5
                "#
            )
            .bind(next_due)
            .bind(price)
            .bind(apply_quota_upgrade_now)
            .bind(target_quota_gb)
            .bind(row.id)
            .execute(&mut *tx)
            .await?;
            if row.is_trial {
                sqlx::query("UPDATE customers SET had_trial = true WHERE id = $1").bind(row.customer_id).execute(&mut *tx).await?;
            }

            if apply_quota_upgrade_now && !row.provider_resource_id.is_empty() {
                // Insert a job to upgrade the quota in SFTPGo
                let job_id = Uuid::now_v7();
                let quota_size = (target_quota_gb as u64).saturating_mul(1024 * 1024 * 1024);
                let payload = serde_json::json!({
                    "resource_id": row.provider_resource_id,
                    "provider_resource_id": row.provider_resource_id,
                    "quota_size": quota_size,
                });

                sqlx::query(
                    r#"
                    INSERT INTO jobs (id, task, target_api, customer_id, service_id, request_payload, scheduled_at)
                    VALUES ($1, 'modify', $2, $3, $4, $5, now())
                    "#
                )
                .bind(job_id)
                .bind(&row.provider)
                .bind(row.customer_id)
                .bind(row.id)
                .bind(payload)
                .execute(&mut *tx)
                .await?;
            }

            tx.commit().await?;
            info!("successfully renewed service {}", row.id);

            if let (Some(invoice_id), Some(ref notifier)) = (created_invoice_id, &self.notifier) {
                notifier.on_invoice_created(invoice_id).await;
            }
        }

        // Process Account-Level OCD Domain Add-On (€1.99/mo per Account) renewals & period-end cancellations
        self.process_ocd_domain_addon_renewals().await?;

        Ok(())
    }

    async fn process_ocd_domain_addon_renewals(&self) -> Result<(), sqlx::Error> {
        #[derive(sqlx::FromRow)]
        struct AddonRenewalRow {
            id: Uuid,
            customer_id: Uuid,
            price_eur: rust_decimal::Decimal,
            cancel_at_period_end: bool,
        }

        loop {
            let mut tx = self.pool.begin().await?;
            let next_addon: Option<AddonRenewalRow> = sqlx::query_as(
                r#"SELECT id, customer_id, price_eur, cancel_at_period_end
                   FROM ocd_domain_addons
                   WHERE status = 'active' AND next_due <= now()
                   ORDER BY next_due ASC
                   LIMIT 1
                   FOR UPDATE SKIP LOCKED"#,
            )
            .fetch_optional(&mut *tx)
            .await?;

            let Some(addon) = next_addon else {
                break;
            };

            if addon.cancel_at_period_end {
                sqlx::query(
                    "UPDATE ocd_domain_addons SET status = 'canceled', cancel_at_period_end = false, updated_at = now() WHERE id = $1",
                )
                .bind(addon.id)
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                continue;
            }

            // Suspend add-on if customer has an overdue unpaid add-on invoice instead of extending next_due
            let has_overdue_addon_invoice: bool = sqlx::query_scalar(
                r#"SELECT EXISTS(
                       SELECT 1 FROM invoices
                       WHERE customer_id = $1
                         AND status IN ('pending'::invoice_status, 'overdue'::invoice_status)
                         AND due_date < CURRENT_DATE
                         AND notes LIKE '%OCD Domain & Subdomain Add-On%'
                   )"#,
            )
            .bind(addon.customer_id)
            .fetch_one(&mut *tx)
            .await?;

            if has_overdue_addon_invoice {
                sqlx::query(
                    "UPDATE ocd_domain_addons SET status = 'suspended', updated_at = now() WHERE id = $1",
                )
                .bind(addon.id)
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                continue;
            }

            let setting_rows: Vec<(String, serde_json::Value)> = sqlx::query_as(
                "SELECT key, value FROM settings WHERE key IN ('taxMode', 'defaultTaxRate', 'tax_rate_percent')",
            )
            .fetch_all(&mut *tx)
            .await?;

            let mut tax_mode: Option<String> = None;
            let mut tax_rate_override: Option<rust_decimal::Decimal> = None;
            for (k, v) in setting_rows {
                match k.as_str() {
                    "taxMode" => {
                        if let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                            tax_mode = Some(s.to_string());
                        }
                    }
                    "defaultTaxRate" | "tax_rate_percent" => {
                        let parsed = if let Some(s) = v.as_str() {
                            s.trim().parse::<rust_decimal::Decimal>().ok()
                        } else if let Some(n) = v.as_f64() {
                            rust_decimal::Decimal::try_from(n).ok()
                        } else {
                            v.as_i64().map(rust_decimal::Decimal::from)
                        };
                        if let Some(d) = parsed.filter(|d| {
                            *d >= rust_decimal::Decimal::ZERO && *d <= rust_decimal::Decimal::from(100)
                        }) {
                            tax_rate_override = Some(d.round_dp(2));
                        }
                    }
                    _ => {}
                }
            }

            let tax_rate = if tax_mode
                .as_deref()
                .is_some_and(|m| m.eq_ignore_ascii_case("small_business"))
            {
                rust_decimal::Decimal::ZERO
            } else {
                tax_rate_override.unwrap_or(rust_decimal::Decimal::ZERO)
            };

            let invoice_id = Uuid::now_v7();
            let seq_num: i64 = sqlx::query_scalar("SELECT nextval('invoice_number_seq')")
                .fetch_one(&mut *tx)
                .await?;
            let inv_num = format!("INV-{}-{:06}", Utc::now().format("%Y%m"), seq_num);
            let today = Utc::now().date_naive();
            let due_date = today + chrono::Duration::days(7);
            let subtotal = addon.price_eur;
            let tax_amount = (subtotal * (tax_rate / rust_decimal::Decimal::from(100))).round_dp(2);
            let total = (subtotal + tax_amount).round_dp(2);

            sqlx::query(
                r#"INSERT INTO invoices (
                       id, invoice_number, customer_id, status, subtotal, tax_rate, tax_amount, total,
                       issue_date, due_date, notes
                   )
                   VALUES ($1, $2, $3, 'pending'::invoice_status, $4, $5, $6, $7, $8, $9, 'Monthly Renewal: Account-Level OCD Domain & Subdomain Add-On (€1.99/mo)')"#,
            )
            .bind(invoice_id)
            .bind(&inv_num)
            .bind(addon.customer_id)
            .bind(subtotal)
            .bind(tax_rate)
            .bind(tax_amount)
            .bind(total)
            .bind(today)
            .bind(due_date)
            .execute(&mut *tx)
            .await?;
            vaultscope_db::billing::keep_address(&mut *tx, invoice_id).await?;

            sqlx::query(
                r#"INSERT INTO invoice_line_items (id, invoice_id, description, quantity, unit_price, total, service_id, sort_order)
                   VALUES ($1, $2, 'OCD Account Domain Add-On (Unlimited Custom Domains + 5 Additional VaultScope Subdomains)', 1, $3, $3, NULL, 0)"#,
            )
            .bind(Uuid::now_v7())
            .bind(invoice_id)
            .bind(subtotal)
            .execute(&mut *tx)
            .await?;

            sqlx::query(
                "UPDATE ocd_domain_addons SET next_due = now() + interval '1 month', updated_at = now() WHERE id = $1",
            )
            .bind(addon.id)
            .execute(&mut *tx)
            .await?;

            tx.commit().await?;
            if let Some(ref notifier) = self.notifier {
                notifier.on_invoice_created(invoice_id).await;
            }
        }

        Ok(())
    }
}

/// Non-payment suspension settings from CAMOS → Billing → Automations (`settings` table).
/// Missing or invalid values keep the long-standing behaviour: suspend 7 days after the due date.
///
/// Only JSON numbers/booleans count. The previous, purely cosmetic settings page stored strings
/// (`"3"`, `"Enabled"`) that the job never read; honouring them now would silently change
/// suspension timing on upgrade, so they are ignored until the setting is saved again.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SuspensionPolicy {
    pub grace_days: i32,
    pub auto_suspend: bool,
}

impl Default for SuspensionPolicy {
    fn default() -> Self {
        Self { grace_days: 7, auto_suspend: true }
    }
}

impl SuspensionPolicy {
    pub async fn load(pool: &PgPool) -> Self {
        let rows: Vec<(String, serde_json::Value)> = sqlx::query_as(
            "SELECT key, value FROM settings WHERE key IN ('grace_period_days', 'auto_suspend_enabled')",
        )
        .fetch_all(pool)
        .await
        .unwrap_or_default();
        Self::from_values(rows.iter().map(|(k, v)| (k.as_str(), v)))
    }

    pub fn from_values<'a>(values: impl Iterator<Item = (&'a str, &'a serde_json::Value)>) -> Self {
        let mut policy = Self::default();
        for (key, value) in values {
            match key {
                "grace_period_days" => {
                    if let Some(d) = value.as_i64().filter(|d| (1..=60).contains(d)) {
                        policy.grace_days = d as i32;
                    }
                }
                "auto_suspend_enabled" => {
                    if let Some(on) = value.as_bool() {
                        policy.auto_suspend = on;
                    }
                }
                _ => {}
            }
        }
        policy
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suspension_policy_reads_settings_and_falls_back() {
        use serde_json::json;
        let parse = |pairs: &[(&str, serde_json::Value)]| {
            SuspensionPolicy::from_values(pairs.iter().map(|(k, v)| (*k, v)))
        };
        assert_eq!(parse(&[]), SuspensionPolicy::default());
        assert_eq!(parse(&[("grace_period_days", json!(14))]).grace_days, 14);
        // Legacy string values from the old cosmetic page are ignored.
        assert_eq!(parse(&[("grace_period_days", json!("3"))]).grace_days, 7);
        assert_eq!(parse(&[("grace_period_days", json!(0))]).grace_days, 7);
        assert_eq!(parse(&[("grace_period_days", json!(500))]).grace_days, 7);
        assert!(!parse(&[("auto_suspend_enabled", json!(false))]).auto_suspend);
        assert!(parse(&[("auto_suspend_enabled", json!("Disabled"))]).auto_suspend);
        assert!(parse(&[("auto_suspend_enabled", json!("nonsense"))]).auto_suspend);
    }
}

