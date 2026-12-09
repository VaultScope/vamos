mod common;

use uuid::Uuid;
use vaultscope_api::payments::reactivate_paid_services;

async fn customer(pool: &sqlx::PgPool) -> Uuid {
    let id = Uuid::now_v7();
    let short = id.simple().to_string();
    sqlx::query("INSERT INTO customers (id, external_id, username, name, email, status, email_verified) VALUES ($1, $2, $3, 'Pay Test', $4, 'active', true)")
        .bind(id)
        .bind(format!("cust_pay_{short}"))
        .bind(format!("u_pay_{}", &short[20..]))
        .bind(format!("pay_{}@test.local", &short[20..]))
        .execute(pool)
        .await
        .unwrap();
    id
}

async fn service(pool: &sqlx::PgPool, customer: Uuid, product: Uuid, nonpayment: bool) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO services (id, customer_id, product_id, name, status, provider_resource_id, price, next_due, suspended_for_nonpayment)
         VALUES ($1, $2, $3, 'pay-test', 'suspended', $4, 9.99, now(), $5)",
    )
    .bind(id)
    .bind(customer)
    .bind(product)
    .bind(format!("srv-{}", id.simple()))
    .bind(nonpayment)
    .execute(pool)
    .await
    .unwrap();
    id
}

async fn invoice(pool: &sqlx::PgPool, customer: Uuid, service: Uuid, status: &str) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO invoices (id, invoice_number, customer_id, status, subtotal, tax_rate, tax_amount, total, issue_date, due_date)
         VALUES ($1, $2, $3, $4::invoice_status, 9.99, 0, 0, 9.99, CURRENT_DATE - 20, CURRENT_DATE - 10)",
    )
    .bind(id)
    .bind(format!("PAY-{}", id.simple()))
    .bind(customer)
    .bind(status)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO invoice_line_items (id, invoice_id, description, quantity, unit_price, total, service_id, sort_order) VALUES ($1, $2, 'Renewal', 1, 9.99, 9.99, $3, 1)",
    )
    .bind(Uuid::now_v7())
    .bind(id)
    .bind(service)
    .execute(pool)
    .await
    .unwrap();
    id
}

async fn pay(pool: &sqlx::PgPool, invoice: Uuid) -> usize {
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("UPDATE invoices SET status = 'paid', paid_at = now() WHERE id = $1").bind(invoice).execute(&mut *tx).await.unwrap();
    let n = reactivate_paid_services(&mut tx, invoice).await.len();
    tx.commit().await.unwrap();
    n
}

async fn state_of(pool: &sqlx::PgPool, service: Uuid) -> (String, bool, i64) {
    let (status, flag): (String, bool) =
        sqlx::query_as("SELECT status::text, suspended_for_nonpayment FROM services WHERE id = $1").bind(service).fetch_one(pool).await.unwrap();
    let starts: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM jobs WHERE service_id = $1 AND task = 'power_action' AND request_payload->>'action' = 'start'",
    )
    .bind(service)
    .fetch_one(pool)
    .await
    .unwrap();
    (status, flag, starts)
}

#[tokio::test]
async fn paying_overdue_invoice_reactivates_only_billing_suspensions() {
    let pool = common::setup_test_db().await;
    let product = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO products (id, name, category, provider, target, specs, cost, price, setup_fee, stock, user_limit, billing_cycle, hidden)
         VALUES ($1, 'Pay Test VPS', 'vps', 'hetzner_cloud', 'vps', '{}'::jsonb, 1, 9.99, 0, -1, 0, 'monthly', true)",
    )
    .bind(product)
    .execute(&pool)
    .await
    .unwrap();
    let cust = customer(&pool).await;

    // Suspended by billing, one overdue invoice: paying it brings the service back and powers it on.
    let a = service(&pool, cust, product, true).await;
    let inv_a = invoice(&pool, cust, a, "overdue").await;
    assert_eq!(pay(&pool, inv_a).await, 1);
    assert_eq!(state_of(&pool, a).await, ("running".into(), false, 1));
    // Paying again (webhook retry) does nothing more.
    assert_eq!(pay(&pool, inv_a).await, 0);
    assert_eq!(state_of(&pool, a).await.2, 1);

    // Suspended by staff: payment never lifts it.
    let b = service(&pool, cust, product, false).await;
    let inv_b = invoice(&pool, cust, b, "overdue").await;
    assert_eq!(pay(&pool, inv_b).await, 0);
    assert_eq!(state_of(&pool, b).await, ("suspended".into(), false, 0));

    // Two overdue invoices: stays suspended until both are paid.
    let c = service(&pool, cust, product, true).await;
    let inv_c1 = invoice(&pool, cust, c, "overdue").await;
    let inv_c2 = invoice(&pool, cust, c, "overdue").await;
    assert_eq!(pay(&pool, inv_c1).await, 0);
    assert_eq!(state_of(&pool, c).await.0, "suspended");
    assert_eq!(pay(&pool, inv_c2).await, 1);
    assert_eq!(state_of(&pool, c).await, ("running".into(), false, 1));

    for s in [a, b, c] {
        sqlx::query("DELETE FROM jobs WHERE service_id = $1").bind(s).execute(&pool).await.unwrap();
    }
    // Invoices are retention-protected (deletion is refused by a trigger), so the invoice,
    // its services and customer stay behind like other billing fixtures in the test database.
}
