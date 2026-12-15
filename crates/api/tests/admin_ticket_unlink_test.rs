mod common;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

use vaultscope_api::auth::{jwt, Audience, Claims};

/// Staff can unlink a ticket's service by sending `related_service_id: null`; updates that leave
/// the field out keep the link.
#[tokio::test]
async fn admin_ticket_update_unlinks_service_only_when_null_is_sent() {
    let state = common::test_app_state().await;
    let pool = state.db.clone();
    let cust = Uuid::now_v7();
    let tail = cust.simple().to_string()[20..].to_string();
    sqlx::query(
        "INSERT INTO customers (id, external_id, username, name, email, status, email_verified, auth_version)
         VALUES ($1, $2, $3, 'Unlink Test', $4, 'active', true, 1)",
    )
    .bind(cust)
    .bind(format!("cust_unl_{tail}"))
    .bind(format!("u_unl_{tail}"))
    .bind(format!("unl-{tail}@test.local"))
    .execute(&pool)
    .await
    .unwrap();
    let prod = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO products (id, name, category, provider, target, specs, cost, price, setup_fee, stock, user_limit, billing_cycle, hidden)
         VALUES ($1, $2, 'vps', 'hetzner_cloud', 'cx22', '{}'::jsonb, 1, 3, 0, -1, 0, 'monthly', true)",
    )
    .bind(prod)
    .bind(format!("Unlink VPS {tail}"))
    .execute(&pool)
    .await
    .unwrap();
    let svc = Uuid::now_v7();
    sqlx::query("INSERT INTO services (id, customer_id, product_id, name, status, price) VALUES ($1, $2, $3, 'web-1', 'running', 3)")
        .bind(svc)
        .bind(cust)
        .bind(prod)
        .execute(&pool)
        .await
        .unwrap();
    let ticket = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO tickets (id, ticket_number, customer_id, category, subject, status, priority, related_service_id)
         VALUES ($1, $2, $3, 'support', 'Site down', 'open', 'normal', $4)",
    )
    .bind(ticket)
    .bind(format!("TKT-U{tail}"))
    .bind(cust)
    .bind(svc)
    .execute(&pool)
    .await
    .unwrap();

    let role_id: Uuid = sqlx::query_scalar(
        "SELECT id FROM roles WHERE 'tickets.reply' = ANY(permissions) OR '*' = ANY(permissions) ORDER BY name LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let staff = Uuid::now_v7();
    let email = format!("unl_{tail}@vs.test");
    sqlx::query("INSERT INTO staff (id, external_id, username, email, role_id, auth_version) VALUES ($1, $2, $3, $4, $5, 1)")
        .bind(staff)
        .bind(format!("ext_unl_{tail}"))
        .bind(format!("unl_{tail}"))
        .bind(&email)
        .bind(role_id)
        .execute(&pool)
        .await
        .unwrap();
    let tok = jwt::sign(
        &Claims {
            sub: staff,
            email,
            role: "admin".into(),
            audience: Audience::Admin,
            iat: chrono::Utc::now().timestamp(),
            exp: (chrono::Utc::now() + chrono::Duration::hours(1)).timestamp(),
            auth_version: Some(1),
            jti: None,
        },
        &state.config.jwt_secret,
    )
    .unwrap();

    let app = vaultscope_api::routes::build_router(state.clone());
    let put = |body: Value| {
        let app = app.clone();
        let tok = tok.clone();
        async move {
            let resp = app
                .oneshot(
                    Request::builder()
                        .method("PUT")
                        .uri(format!("/api/admin/tickets/{ticket}"))
                        .header(header::AUTHORIZATION, format!("Bearer {tok}"))
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let json: Value = serde_json::from_slice(&to_bytes(resp.into_body(), 1 << 20).await.unwrap()).unwrap_or(Value::Null);
            (status, json)
        }
    };

    // Changing something else keeps the link.
    let (status, body) = put(json!({ "status": "in_progress" })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["related_service_id"], json!(svc.to_string()));

    // An explicit null unlinks it.
    let (status, body) = put(json!({ "related_service_id": null })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["related_service_id"], Value::Null);
    assert_eq!(body["status"], json!("in_progress"));

    // And it can be linked again.
    let (status, body) = put(json!({ "related_service_id": svc })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["related_service_id"], json!(svc.to_string()));
}
