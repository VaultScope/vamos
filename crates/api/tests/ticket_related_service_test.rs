mod common;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use serde_json::Value;
use tower::ServiceExt;
use uuid::Uuid;

/// A ticket's linked service comes back like `GET /services/{id}`: with its product category,
/// and without OCD settings for an API key that may only read tickets.
#[tokio::test]
async fn ticket_returns_linked_service_with_category_and_redacted_settings() {
    let state = common::test_app_state().await;
    let pool = state.db.clone();
    let cust = Uuid::now_v7();
    let short = cust.simple().to_string();
    let tag = &short[20..];
    sqlx::query(
        "INSERT INTO customers (id, external_id, username, name, email, status, email_verified, auth_version)
         VALUES ($1, $2, $3, 'Ticket Svc', $4, 'active', true, 1)",
    )
    .bind(cust)
    .bind(format!("cust_tsvc_{short}"))
    .bind(format!("u_tsvc_{tag}"))
    .bind(format!("tsvc-{tag}@test.local"))
    .execute(&pool)
    .await
    .unwrap();

    let prod = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO products (id, name, category, provider, target, specs, cost, price, setup_fee, stock, user_limit, billing_cycle, hidden)
         VALUES ($1, $2, 'odp', 'ocd_engine', 'ocd', '{}'::jsonb, 1, 3, 0, -1, 0, 'monthly', true)",
    )
    .bind(prod)
    .bind(format!("Ticket OCD {tag}"))
    .execute(&pool)
    .await
    .unwrap();

    let svc = Uuid::now_v7();
    sqlx::query(
        r#"INSERT INTO services (id, customer_id, product_id, name, status, price, config)
           VALUES ($1, $2, $3, 'n8n automations', 'running', 3, '{"env": {"DB_PASSWORD": "hunter2"}}'::jsonb)"#,
    )
    .bind(svc)
    .bind(cust)
    .bind(prod)
    .execute(&pool)
    .await
    .unwrap();

    let ticket = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO tickets (id, ticket_number, customer_id, category, subject, status, priority, related_service_id)
         VALUES ($1, $2, $3, 'support', 'Workflow fails', 'open', 'normal', $4)",
    )
    .bind(ticket)
    .bind(format!("TKT-T{tag}"))
    .bind(cust)
    .bind(svc)
    .execute(&pool)
    .await
    .unwrap();

    let raw = format!("vs_live_{}{}", short, "f00dfeedc0ffee11");
    sqlx::query(
        "INSERT INTO customer_api_keys (customer_id, name, key_prefix, key_hash, scopes, channels)
         VALUES ($1, 'tickets read', $2, $3, ARRAY['tickets:read'], ARRAY['api'])",
    )
    .bind(cust)
    .bind(&raw[..16])
    .bind(vaultscope_api::auth::hash_api_key(&raw))
    .execute(&pool)
    .await
    .unwrap();

    let app = vaultscope_api::routes::build_router(state.clone());
    let resp = app
        .oneshot(
            Request::builder()
                .uri(format!("/api/storefront/tickets/{ticket}"))
                .header(header::AUTHORIZATION, format!("Bearer {raw}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(&to_bytes(resp.into_body(), 1 << 20).await.unwrap()).unwrap();
    let related = &body["related_service"];
    assert_eq!(related["id"], svc.to_string());
    assert_eq!(related["name"], "n8n automations");
    assert_eq!(related["product_category"], "odp");
    assert_eq!(related["product_provider"], "ocd_engine");
    assert_eq!(related["config"]["env"]["DB_PASSWORD"], "[redacted]");

    sqlx::query("DELETE FROM customers WHERE id = $1").bind(cust).execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM products WHERE id = $1").bind(prod).execute(&pool).await.unwrap();
}
