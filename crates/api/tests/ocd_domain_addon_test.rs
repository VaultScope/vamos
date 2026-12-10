//! Domain Add-On lifecycle: what gets routed with and without the add-on, and paying an
//! overdue add-on invoice brings a suspended add-on back.

mod common;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use chrono::{Duration, Utc};
use tower::ServiceExt;
use uuid::Uuid;
use vaultscope_api::routes::build_router;

async fn insert_customer(pool: &sqlx::PgPool) -> Uuid {
    let id = Uuid::now_v7();
    let short = id.simple().to_string();
    sqlx::query(
        "INSERT INTO customers (id, external_id, username, name, email, status, email_verified)
         VALUES ($1, $2, $3, 'Addon Test', $4, 'active', true)",
    )
    .bind(id)
    .bind(format!("cust_addon_{short}"))
    .bind(format!("u_addon_{}", &short[20..]))
    .bind(format!("addon_{}@test.local", &short[20..]))
    .execute(pool)
    .await
    .unwrap();
    id
}

async fn insert_domain(pool: &sqlx::PgPool, customer: Uuid, service: Uuid, domain: &str, kind: &str, age_min: i64) {
    sqlx::query(
        "INSERT INTO ocd_domains (customer_id, service_id, domain, domain_type, target_port, verification_token,
                                  verification_record_name, verification_record_value, dns_verified, tls_status, created_at)
         VALUES ($1, $2, $3, $4, 3000, 'tok', 'n', 'v', true, 'active', $5)",
    )
    .bind(customer)
    .bind(service)
    .bind(domain)
    .bind(kind)
    .bind(Utc::now() - Duration::minutes(age_min))
    .execute(pool)
    .await
    .unwrap();
}

async fn routed(app: &axum::Router, token: &str, mine: &[&str]) -> Vec<String> {
    let req = Request::builder()
        .uri("/api/storefront/ocd/domains/ingress-sync?format=caddy&on_demand=false&upstream_host=176.9.0.167")
        .header("x-ingress-token", token)
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let text = String::from_utf8(to_bytes(resp.into_body(), 1 << 22).await.unwrap().to_vec()).unwrap();
    let mut out: Vec<String> = text
        .lines()
        .filter_map(|l| l.strip_suffix(" {"))
        .filter(|d| mine.contains(d))
        .map(str::to_string)
        .collect();
    out.sort();
    out
}

#[tokio::test]
async fn domain_addon_routing_and_reactivation_after_payment() {
    let state = common::test_app_state().await;
    let pool = state.db.clone();
    let token = match state.config.ocd_ingress_sync_token(Some(&pool)).await {
        Some(t) => t,
        None => {
            std::env::set_var("OCD_INGRESS_SYNC_TOKEN", "addon-test-ingress-token-0123456789");
            "addon-test-ingress-token-0123456789".to_string()
        }
    };
    let app = build_router(state);

    let cust = insert_customer(&pool).await;
    let tag = &cust.simple().to_string()[20..];
    let prod = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO products (id, name, category, provider, target, specs, cost, price, setup_fee, stock, user_limit, billing_cycle, hidden)
         VALUES ($1, $2, 'ocd', 'ocd_engine', 'ocd', '{}'::jsonb, 1, 5, 0, -1, 0, 'monthly', true)",
    )
    .bind(prod)
    .bind(format!("OCD Addon Test {tag}"))
    .execute(&pool)
    .await
    .unwrap();
    let svc = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO services (id, customer_id, product_id, name, status, provider_resource_id, price, next_due)
         VALUES ($1, $2, $3, 'addon test app', 'running', '', 5, now() + interval '20 days')",
    )
    .bind(svc)
    .bind(cust)
    .bind(prod)
    .execute(&pool)
    .await
    .unwrap();

    let free = format!("free-{tag}.vaultscope.dev");
    let extra = format!("extra-{tag}.vaultscope.dev");
    let custom = format!("app-{tag}.example.org");
    insert_domain(&pool, cust, svc, &free, "vaultscope_subdomain", 30).await;
    insert_domain(&pool, cust, svc, &extra, "vaultscope_subdomain", 20).await;
    insert_domain(&pool, cust, svc, &custom, "custom_domain", 10).await;
    let mine = [free.as_str(), extra.as_str(), custom.as_str()];

    // Without the add-on: one free subdomain (one OCD instance), nothing else.
    assert_eq!(routed(&app, &token, &mine).await, vec![free.clone()]);

    // Active add-on: everything.
    let addon = Uuid::now_v7();
    sqlx::query("INSERT INTO ocd_domain_addons (id, customer_id, status, next_due) VALUES ($1, $2, 'active', now() + interval '1 month')")
        .bind(addon)
        .bind(cust)
        .execute(&pool)
        .await
        .unwrap();
    let mut all: Vec<String> = mine.iter().map(|s| s.to_string()).collect();
    all.sort();
    assert_eq!(routed(&app, &token, &mine).await, all);

    // Suspended for an overdue renewal invoice: back to the free subdomain only.
    sqlx::query("UPDATE ocd_domain_addons SET status = 'suspended', next_due = now() - interval '1 day' WHERE id = $1")
        .bind(addon)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(routed(&app, &token, &mine).await, vec![free.clone()]);

    let inv = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO invoices (id, customer_id, invoice_number, status, subtotal, tax_rate, tax_amount, total, issue_date, due_date, notes)
         VALUES ($1, $2, $3, 'overdue'::invoice_status, 1.99, 0, 0, 1.99, CURRENT_DATE - 20, CURRENT_DATE - 6,
                 'Monthly Renewal: Account-Level OCD Domain & Subdomain Add-On (€1.99/mo)')",
    )
    .bind(inv)
    .bind(cust)
    .bind(format!("INV-ADDON-{tag}"))
    .execute(&pool)
    .await
    .unwrap();

    // Paying it brings the add-on and all domains back.
    sqlx::query("UPDATE invoices SET status = 'paid'::invoice_status, paid_at = now() WHERE id = $1")
        .bind(inv)
        .execute(&pool)
        .await
        .unwrap();
    let mut tx = pool.begin().await.unwrap();
    vaultscope_api::payments::after_invoice_paid(&mut tx, inv, "test").await;
    tx.commit().await.unwrap();
    let status: String = sqlx::query_scalar("SELECT status FROM ocd_domain_addons WHERE id = $1")
        .bind(addon)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(status, "active");
    assert_eq!(routed(&app, &token, &mine).await, all);

    // A cancelled add-on is never revived by an unrelated payment.
    sqlx::query("UPDATE ocd_domain_addons SET status = 'canceled' WHERE id = $1")
        .bind(addon)
        .execute(&pool)
        .await
        .unwrap();
    let mut tx = pool.begin().await.unwrap();
    vaultscope_api::payments::after_invoice_paid(&mut tx, inv, "test").await;
    tx.commit().await.unwrap();
    let status: String = sqlx::query_scalar("SELECT status FROM ocd_domain_addons WHERE id = $1")
        .bind(addon)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(status, "canceled");

    let _ = sqlx::query("DELETE FROM invoices WHERE customer_id = $1").bind(cust).execute(&pool).await;
    let _ = sqlx::query("DELETE FROM ocd_domain_addons WHERE customer_id = $1").bind(cust).execute(&pool).await;
    let _ = sqlx::query("DELETE FROM ocd_domains WHERE customer_id = $1").bind(cust).execute(&pool).await;
    let _ = sqlx::query("DELETE FROM services WHERE id = $1").bind(svc).execute(&pool).await;
    let _ = sqlx::query("DELETE FROM products WHERE id = $1").bind(prod).execute(&pool).await;
    let _ = sqlx::query("DELETE FROM customers WHERE id = $1").bind(cust).execute(&pool).await;
}
