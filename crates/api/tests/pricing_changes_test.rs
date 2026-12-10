//! Price changes are recorded for the CAMOS dashboard and sent as webhooks with a diff block
//! and an affected-products block.

mod common;

use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;
use vaultscope_api::auth::{jwt, Audience, Claims};

async fn csrf(app: &Router) -> (String, String) {
    let resp = app.clone().oneshot(Request::builder().uri("/api/csrf").body(Body::empty()).unwrap()).await.unwrap();
    let cookie = resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(|s| s.split(';').next().unwrap_or("").trim().to_string())
        .collect::<Vec<_>>()
        .join("; ");
    let body: Value = serde_json::from_slice(&to_bytes(resp.into_body(), 65536).await.unwrap()).unwrap();
    (cookie, body["token"].as_str().unwrap().to_string())
}

async fn send(app: &Router, token: &str, cookie: &str, csrf: &str, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::COOKIE, cookie)
        .header("x-csrf-token", csrf);
    let body = match body {
        Some(b) => {
            req = req.header(header::CONTENT_TYPE, "application/json");
            Body::from(b.to_string())
        }
        None => Body::empty(),
    };
    let resp = app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 4 * 1024 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test]
async fn staff_price_edit_is_recorded_and_sent_with_diff_blocks() {
    let state = common::test_app_state().await;
    let db = state.db.clone();

    // Staff member whose role can edit products.
    let role_id: Uuid = sqlx::query_scalar(
        "SELECT id FROM roles WHERE 'products.edit' = ANY(permissions) OR '*' = ANY(permissions) ORDER BY name LIMIT 1",
    )
    .fetch_one(&db)
    .await
    .expect("a role with products.edit");
    let staff_id = Uuid::now_v7();
    let tail = staff_id.simple().to_string()[20..].to_string();
    sqlx::query("INSERT INTO staff (id, external_id, username, email, role_id, auth_version) VALUES ($1, $2, $3, $4, $5, 1)")
        .bind(staff_id)
        .bind(format!("ext_price_{tail}"))
        .bind(format!("price_{tail}"))
        .bind(format!("price_{tail}@vs.test"))
        .bind(role_id)
        .execute(&db)
        .await
        .unwrap();
    let token = jwt::sign(
        &Claims {
            sub: staff_id,
            email: format!("price_{tail}@vs.test"),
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

    // A webhook subscribed to the event (the worker isn't running, so deliveries stay queued).
    let hook_id = Uuid::now_v7();
    sqlx::query("INSERT INTO webhooks (id, name, kind, url_encrypted, url_hint, events) VALUES ($1, 'price test', 'discord', 'x', 'x', ARRAY['product.price_changed'])")
        .bind(hook_id)
        .execute(&db)
        .await
        .unwrap();

    let product_id = Uuid::now_v7();
    let name = format!("Price Test VPS {tail}");
    sqlx::query(
        "INSERT INTO products (id, name, category, provider, target, specs, cost, price, setup_fee, stock, user_limit, billing_cycle, hidden)
         VALUES ($1, $2, 'vps', 'hetzner_cloud', 'cx22', '{}'::jsonb, 5.00, 10.00, 0, -1, 0, 'monthly', true)",
    )
    .bind(product_id)
    .bind(&name)
    .execute(&db)
    .await
    .unwrap();

    let app = vaultscope_api::routes::build_router(state.clone());
    let (cookie, csrf) = csrf(&app).await;
    let payload = |price: f64, cost: f64, label: &str| {
        json!({ "name": label, "category": "vps", "provider": "hetzner_cloud", "target": "cx22", "specs": {},
                "cost": cost, "price": price, "setup_fee": 0, "billing_cycle": "monthly", "hidden": true })
    };

    // 1. Price 10 → 12 and cost 5 → 11: one event with both changes, flagged at/below cost? No: 12 > 11.
    let (code, _) = send(&app, &token, &cookie, &csrf, "PUT", &format!("/api/admin/products/{product_id}"), Some(payload(12.0, 11.0, &name))).await;
    assert_eq!(code, StatusCode::OK);

    let mut event: Option<(String, Option<String>, Value, Value)> = None;
    for _ in 0..30 {
        event = sqlx::query_as(
            "SELECT source, actor_email, changes, affected_products FROM price_change_events
             WHERE changes @> $1 ORDER BY created_at DESC LIMIT 1",
        )
        .bind(json!([{ "id": product_id.to_string() }]))
        .fetch_optional(&db)
        .await
        .unwrap();
        if event.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (source, actor, changes, affected) = event.expect("price change recorded");
    assert_eq!(source, "staff_edit");
    assert_eq!(actor.as_deref(), Some(format!("price_{tail}@vs.test").as_str()));
    let fields: Vec<&str> = changes.as_array().unwrap().iter().map(|c| c["field"].as_str().unwrap()).collect();
    assert_eq!(fields, vec!["cost", "price"]);
    assert_eq!(affected[0]["name"], name.as_str());
    assert_eq!(affected[0]["at_or_below_cost"], false);

    // The queued delivery carries the diff and affected-products blocks.
    let payload_v: Value = sqlx::query_scalar(
        "SELECT payload FROM webhook_deliveries WHERE webhook_id = $1 AND event = 'product.price_changed' ORDER BY created_at DESC LIMIT 1",
    )
    .bind(hook_id)
    .fetch_one(&db)
    .await
    .expect("webhook delivery queued");
    let blocks = payload_v["blocks"].as_array().unwrap();
    assert_eq!(blocks[0]["lang"], "diff");
    let diff = blocks[0]["body"].as_str().unwrap();
    assert!(diff.lines().any(|l| l.starts_with("- Price Test VPS") && l.contains("price") && l.contains("10.00")));
    assert!(diff.lines().any(|l| l.starts_with("+ Price Test VPS") && l.contains("12.00") && l.contains("(+20.0%)")));
    assert_eq!(blocks[1]["title"], "Affected products");
    assert!(blocks[1]["body"].as_str().unwrap().contains("Price Test VPS"));

    // 2. Price below the cost: flagged.
    let (code, _) = send(&app, &token, &cookie, &csrf, "PUT", &format!("/api/admin/products/{product_id}"), Some(payload(10.5, 11.0, &name))).await;
    assert_eq!(code, StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let flagged: bool = sqlx::query_scalar(
        "SELECT (affected_products->0->>'at_or_below_cost')::boolean FROM price_change_events WHERE changes @> $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(json!([{ "id": product_id.to_string() }]))
    .fetch_one(&db)
    .await
    .unwrap();
    assert!(flagged);

    // 3. Renaming without touching prices records nothing.
    let count = |db: sqlx::PgPool| async move {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM price_change_events WHERE changes @> $1")
            .bind(json!([{ "id": product_id.to_string() }]))
            .fetch_one(&db)
            .await
            .unwrap()
    };
    let before = count(db.clone()).await;
    let (code, _) = send(&app, &token, &cookie, &csrf, "PUT", &format!("/api/admin/products/{product_id}"), Some(payload(10.5, 11.0, &format!("{name} renamed")))).await;
    assert_eq!(code, StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(count(db.clone()).await, before);

    // 4. CAMOS dashboard endpoint lists it; customers can't read it.
    let (code, list) = send(&app, &token, &cookie, &csrf, "GET", "/api/admin/pricing-changes?limit=50", None).await;
    assert_eq!(code, StatusCode::OK);
    assert!(list.as_array().unwrap().iter().any(|e| e["changes"].to_string().contains(&product_id.to_string())));
    let customer_token = jwt::sign(
        &Claims {
            sub: Uuid::now_v7(),
            email: "c@test.local".into(),
            role: "customer".into(),
            audience: Audience::Storefront,
            iat: chrono::Utc::now().timestamp(),
            exp: (chrono::Utc::now() + chrono::Duration::hours(1)).timestamp(),
            auth_version: Some(1),
            jti: None,
        },
        &state.config.jwt_secret,
    )
    .unwrap();
    let (code, _) = send(&app, &customer_token, &cookie, &csrf, "GET", "/api/admin/pricing-changes", None).await;
    assert!(code == StatusCode::FORBIDDEN || code == StatusCode::UNAUTHORIZED, "got {code}");

    sqlx::query("DELETE FROM webhooks WHERE id = $1").bind(hook_id).execute(&db).await.unwrap();
    sqlx::query("DELETE FROM products WHERE id = $1").bind(product_id).execute(&db).await.unwrap();
}
