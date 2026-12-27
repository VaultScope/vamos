//! First steps: which are done, for which services they stand there, and hiding them.
mod common;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use axum::Router;
use chrono::{Duration, Utc};
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

use vaultscope_api::auth::{jwt, Audience, Claims};
use vaultscope_api::state::AppState;

fn token(state: &AppState, sub: Uuid) -> String {
    jwt::sign(
        &Claims {
            sub,
            email: "steps@vs.test".into(),
            role: "customer".into(),
            audience: Audience::Storefront,
            iat: Utc::now().timestamp(),
            exp: (Utc::now() + Duration::hours(1)).timestamp(),
            auth_version: Some(1),
            jti: None,
        },
        &state.config.jwt_secret,
    )
    .unwrap()
}

async fn send(app: &Router, token: &str, method: &str, uri: &str) -> (StatusCode, Value) {
    let resp = app.clone().oneshot(Request::builder().uri("/api/csrf").body(Body::empty()).unwrap()).await.unwrap();
    let cookie = resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok()?.split(';').next().map(str::to_string))
        .collect::<Vec<_>>()
        .join("; ");
    let csrf: Value = serde_json::from_slice(&to_bytes(resp.into_body(), 1 << 20).await.unwrap()).unwrap();
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::COOKIE, cookie)
        .header("x-csrf-token", csrf["token"].as_str().unwrap())
        .header(header::CONTENT_TYPE, "application/json");
    if !token.is_empty() {
        req = req.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let req = req.body(Body::empty()).unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 8 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn customer(state: &AppState, days: i32) -> Uuid {
    let id = Uuid::now_v7();
    let tail = id.simple().to_string();
    sqlx::query(
        "INSERT INTO customers (id, external_id, username, name, email, status, email_verified, auth_version, created_at)
         VALUES ($1, $2, $3, 'Test', $4, 'active', true, 1, now() - make_interval(days => $5))",
    )
    .bind(id)
    .bind(format!("cust_steps_{tail}"))
    .bind(format!("f_{}", &tail[16..]))
    .bind(format!("{tail}@vs.test"))
    .bind(days)
    .execute(&state.db)
    .await
    .unwrap();
    id
}

async fn product(state: &AppState, category: &str) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query("INSERT INTO products (id, name, category, provider, target, specs, cost, price, stock, hidden) VALUES ($1, $2, $3, 'test', 'x', $4, 0, 1, 1, true)")
        .bind(id)
        .bind(format!("Plan {}", id.simple()))
        .bind(category)
        .bind(json!({}))
        .execute(&state.db)
        .await
        .unwrap();
    id
}

async fn service(state: &AppState, customer: Uuid, product: Uuid, status: &str, days: i32) -> String {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO services (id, customer_id, product_id, name, status, config, price, created_at)
         VALUES ($1, $2, $3, 'x', $4::service_status, '{}', 1, now() - make_interval(days => $5))",
    )
    .bind(id)
    .bind(customer)
    .bind(product)
    .bind(status)
    .bind(days)
    .execute(&state.db)
    .await
    .unwrap();
    id.to_string()
}

const PATH: &str = "/api/storefront/first-steps";

#[tokio::test]
async fn the_steps_of_an_account() {
    let state = common::test_app_state().await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let id = customer(&state, 1).await;
    let me = token(&state, id);

    let (status, seen) = send(&app, &me, "GET", PATH).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(seen["account"]["service"], false);
    assert_eq!(seen["account"]["secured"], false);
    assert_eq!(seen["account"]["app"], false);

    // A key made by hand is not an app.
    let key = "INSERT INTO customer_api_keys (id, customer_id, name, key_prefix, key_hash, scopes, channels, app) VALUES ($1, $2, 'k', 'vs_live_x', $3, '{account:read}', '{api}', $4)";
    sqlx::query(key).bind(Uuid::now_v7()).bind(id).bind(Uuid::now_v7().to_string()).bind(None::<String>).execute(&state.db).await.unwrap();
    assert_eq!(send(&app, &me, "GET", PATH).await.1["account"]["app"], false);

    sqlx::query(key).bind(Uuid::now_v7()).bind(id).bind(Uuid::now_v7().to_string()).bind(Some("vi")).execute(&state.db).await.unwrap();
    sqlx::query("UPDATE customers SET two_factor_enabled = true WHERE id = $1").bind(id).execute(&state.db).await.unwrap();
    let plan = product(&state, "vps").await;
    service(&state, id, plan, "terminated", 0).await;
    let (_, seen) = send(&app, &me, "GET", PATH).await;
    assert_eq!((&seen["account"]["service"], &seen["account"]["secured"], &seen["account"]["app"]), (&json!(true), &json!(true), &json!(true)));

    assert_eq!(send(&app, &me, "PUT", &format!("{PATH}/hidden")).await.0, StatusCode::OK);
    assert!(send(&app, &me, "GET", PATH).await.1.get("account").is_none());

    // Nobody who has been here for longer is asked to begin.
    let old = customer(&state, 31).await;
    assert!(send(&app, &token(&state, old), "GET", PATH).await.1.get("account").is_none());
    assert_eq!(send(&app, "", "GET", PATH).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_steps_of_services() {
    let state = common::test_app_state().await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let id = customer(&state, 400).await;
    let me = token(&state, id);
    let (vps, storage, dedicated) = (product(&state, "vps").await, product(&state, "storage").await, product(&state, "dedicated").await);
    let first = service(&state, id, vps, "running", 3).await;
    service(&state, id, vps, "running", 1).await;
    service(&state, id, storage, "running", 40).await;
    service(&state, id, storage, "running", 2).await;
    service(&state, id, dedicated, "pending", 1).await;

    // The first of its kind, new and running. An old account counts just the same.
    assert_eq!(send(&app, &me, "GET", PATH).await.1["services"], json!([first]));

    let hide = format!("{PATH}/services/{first}/hidden");
    let other = token(&state, customer(&state, 1).await);
    assert_eq!(send(&app, &other, "PUT", &hide).await.0, StatusCode::NOT_FOUND);
    assert_eq!(send(&app, &me, "GET", PATH).await.1["services"], json!([first]));
    assert_eq!(send(&app, &me, "PUT", &hide).await.0, StatusCode::OK);
    assert_eq!(send(&app, &me, "GET", PATH).await.1["services"], json!([]));
}
