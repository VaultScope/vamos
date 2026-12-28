//! A password in front of an app: only the ingress gets its hash, and nothing opens the app by accident.

mod common;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use axum::Router;
use chrono::{Duration, Utc};
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;
use vaultscope_api::auth::{jwt, Audience, Claims};
use vaultscope_api::routes::build_router;
use vaultscope_api::state::AppState;

const TOKEN: &str = "login-test-ingress-token-0123456789";

async fn customer(state: &AppState) -> (Uuid, String) {
    let id = Uuid::now_v7();
    let tag = id.simple().to_string()[20..].to_string();
    sqlx::query("INSERT INTO customers (id, external_id, username, name, email, status, email_verified) VALUES ($1, $2, $2, 'Login', $3, 'active', true)")
        .bind(id)
        .bind(format!("login_{tag}"))
        .bind(format!("login_{tag}@test.local"))
        .execute(&state.db)
        .await
        .unwrap();
    let claims = Claims {
        sub: id,
        email: "login@test.local".into(),
        role: "customer".into(),
        audience: Audience::Storefront,
        iat: Utc::now().timestamp(),
        exp: (Utc::now() + Duration::hours(1)).timestamp(),
        auth_version: Some(1),
        jti: None,
    };
    (id, jwt::sign(&claims, &state.config.jwt_secret).unwrap())
}

async fn app_of(state: &AppState, customer: Uuid, domain: &str) -> Uuid {
    let (product, service) = (Uuid::now_v7(), Uuid::now_v7());
    sqlx::query("INSERT INTO products (id, name, category, provider, target, specs, cost, price, setup_fee, stock, user_limit, billing_cycle, hidden) VALUES ($1, $2, 'ocd', 'ocd_engine', 'ocd', '{}'::jsonb, 1, 5, 0, -1, 0, 'monthly', true)")
        .bind(product)
        .bind(format!("Login {product}"))
        .execute(&state.db)
        .await
        .unwrap();
    sqlx::query("INSERT INTO services (id, customer_id, product_id, name, status, provider_resource_id, price, next_due) VALUES ($1, $2, $3, 'wiki', 'running', 'x', 5, now() + interval '20 days')")
        .bind(service)
        .bind(customer)
        .bind(product)
        .execute(&state.db)
        .await
        .unwrap();
    sqlx::query("INSERT INTO ocd_domains (customer_id, service_id, domain, domain_type, target_port, verification_token, verification_record_name, verification_record_value, dns_verified, tls_status) VALUES ($1, $2, $3, 'vaultscope_subdomain', 3000, 'tok', 'n', 'v', true, 'active')")
        .bind(customer)
        .bind(service)
        .bind(domain)
        .execute(&state.db)
        .await
        .unwrap();
    service
}

async fn send(app: &Router, method: &str, path: &str, token: &str, body: Option<Value>) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(body.map_or(Body::empty(), |b| Body::from(b.to_string())))
        .unwrap();
    let answer = app.clone().oneshot(request).await.unwrap();
    let status = answer.status();
    (status, serde_json::from_slice(&to_bytes(answer.into_body(), 1 << 22).await.unwrap()).unwrap_or_default())
}

/// The block of one address in the list of the ingress.
async fn block(app: &Router, domain: &str, more: &str) -> Option<String> {
    let request = Request::builder()
        .uri(format!("/api/storefront/ocd/domains/ingress-sync?format=caddy&on_demand=false&upstream_host=192.0.2.1{more}"))
        .header("x-ingress-token", TOKEN)
        .body(Body::empty())
        .unwrap();
    let answer = app.clone().oneshot(request).await.unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    let text = String::from_utf8(to_bytes(answer.into_body(), 1 << 22).await.unwrap().to_vec()).unwrap();
    text.split("\n\n").find(|b| b.starts_with(&format!("{domain} {{"))).map(str::to_string)
}

#[tokio::test]
async fn an_app_can_ask_for_a_password_first() {
    std::env::set_var("OCD_INGRESS_SYNC_TOKEN", TOKEN);
    let state = common::test_app_state().await;
    let app = build_router(state.clone());
    let (me, token) = customer(&state).await;
    let (_, other) = customer(&state).await;
    let domain = format!("wiki-{}.vaultscope.dev", &me.simple().to_string()[20..]);
    let service = app_of(&state, me, &domain).await;
    let path = format!("/api/storefront/ocd/instances/{service}/web-login");
    let login = |name: &str, password: &str| Some(json!({ "username": name, "password": password }));

    // The ingress has to know logins first.
    assert!(block(&app, &domain, "").await.unwrap().contains("reverse_proxy"));
    assert_eq!(send(&app, "GET", &path, &token, None).await.1, json!({ "username": null, "in_force": false, "available": false }));
    assert_eq!(send(&app, "PUT", &path, &token, login("team", "correct horse")).await.0, StatusCode::BAD_REQUEST);
    assert!(!block(&app, &domain, "&logins=true").await.unwrap().contains("basic_auth"));

    for (name, password) in [("team {", "correct horse"), ("team", "short"), ("team", "line\nbreak in it"), ("", "correct horse")] {
        assert_eq!(send(&app, "PUT", &path, &token, login(name, password)).await.0, StatusCode::BAD_REQUEST, "{name:?} {password:?}");
    }
    assert_eq!(send(&app, "PUT", &path, &other, login("team", "correct horse")).await.0, StatusCode::NOT_FOUND);
    assert_eq!(send(&app, "PUT", &path, &token, login("team", "correct horse")).await.0, StatusCode::OK);
    assert_eq!(send(&app, "GET", &path, &token, None).await.1, json!({ "username": "team", "in_force": false, "available": true }));

    // An ingress that can't ask for it doesn't get the address at all.
    assert_eq!(block(&app, &domain, "").await, None);
    let asks = block(&app, &domain, "&logins=true").await.unwrap();
    let hash = asks.split("team ").nth(1).unwrap().lines().next().unwrap();
    assert!(bcrypt::verify("correct horse", hash).unwrap());
    assert!(asks.contains("header_up -Authorization"), "{asks}");
    assert_eq!(send(&app, "GET", &path, &token, None).await.1["in_force"], json!(true));

    assert_eq!(send(&app, "DELETE", &path, &token, None).await.0, StatusCode::OK);
    assert!(!block(&app, &domain, "").await.unwrap().contains("basic_auth"));
}
