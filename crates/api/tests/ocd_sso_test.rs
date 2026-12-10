mod common;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tower::ServiceExt;
use uuid::Uuid;

use vaultscope_api::config::OcdSsoConfig;
use vaultscope_api::routes::build_router;

const SECRET: &str = "test-secret-0123456789abcdef0123456789";
const REDIRECT: &str = "https://ocd.example.test/auth/oauth/callback/authentik";

fn sha(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

async fn send(app: &axum::Router, req: Request<Body>) -> (StatusCode, Value, Option<String>) {
    let mut req = req;
    req.extensions_mut().insert(ConnectInfo(SocketAddr::from(([203, 0, 113, 77], 40000))));
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let location = resp.headers().get("location").and_then(|v| v.to_str().ok()).map(str::to_string);
    let bytes = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null), location)
}

fn token_request(code: &str, secret: &str, redirect: &str) -> Request<Body> {
    let body = format!(
        "grant_type=authorization_code&client_id=ocd-panel&client_secret={secret}&code={code}&redirect_uri={}",
        redirect.replace(':', "%3A").replace('/', "%2F")
    );
    Request::builder()
        .method("POST")
        .uri("/api/oauth/ocd/application/o/token/")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .unwrap()
}

fn userinfo_request(token: &str) -> Request<Body> {
    Request::builder()
        .uri("/api/oauth/ocd/application/o/userinfo/")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap()
}

async fn insert_code(pool: &sqlx::PgPool, code: &str, customer: Uuid, ttl_secs: i32) {
    sqlx::query(
        "INSERT INTO ocd_sso_tokens (token_hash, kind, customer_id, redirect_uri, expires_at)
         VALUES ($1, 'code', $2, $3, now() + make_interval(secs => $4))",
    )
    .bind(sha(code))
    .bind(customer)
    .bind(REDIRECT)
    .bind(ttl_secs)
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
async fn ocd_sso_code_exchange_is_single_use_checked_and_blocks_suspended_customers() {
    let mut state = common::test_app_state().await;
    let mut cfg = (*state.config).clone();
    cfg.ocd_sso = Some(OcdSsoConfig {
        client_id: "ocd-panel".into(),
        client_secret: SECRET.into(),
        redirect_uri: REDIRECT.into(),
    });
    state.config = Arc::new(cfg);
    let pool = state.db.clone();
    let app = build_router(state);

    let id = Uuid::now_v7();
    let short = id.simple().to_string();
    let email = format!("sso-{}@test.local", &short[20..]);
    sqlx::query(
        "INSERT INTO customers (id, external_id, username, name, email, status, email_verified, password_hash, auth_version)
         VALUES ($1, $2, $3, 'SSO Test', $4, 'active', true, 'x', 1)",
    )
    .bind(id)
    .bind(format!("cust_sso_{short}"))
    .bind(format!("u_sso_{}", &short[20..]))
    .bind(&email)
    .execute(&pool)
    .await
    .unwrap();

    // The browser step only forwards to the storefront page.
    let (s, _, loc) = send(
        &app,
        Request::builder()
            .uri("/api/oauth/ocd/application/o/authorize/?client_id=ocd-panel&state=abc")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert!(s.is_redirection(), "{s}");
    assert!(loc.unwrap().ends_with("/dashboard/ocd-login?client_id=ocd-panel&state=abc"));

    // Wrong secret and wrong redirect URI are refused; neither burns the code for the wrong caller.
    let code = format!("code{short}");
    insert_code(&pool, &code, id, 60).await;
    let (s, body, _) = send(&app, token_request(&code, "wrong-secret-0123456789abcdef01234567", REDIRECT)).await;
    assert_eq!((s, body["error"].as_str()), (StatusCode::UNAUTHORIZED, Some("invalid_client")));

    let (s, body, _) = send(&app, token_request(&code, SECRET, "https://evil.example/cb")).await;
    assert_eq!((s, body["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_grant")));

    // A code claimed with a bad redirect is spent: replay with the right one fails too.
    let (s, _, _) = send(&app, token_request(&code, SECRET, REDIRECT)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Happy path.
    let code2 = format!("code2{short}");
    insert_code(&pool, &code2, id, 60).await;
    let (s, body, _) = send(&app, token_request(&code2, SECRET, REDIRECT)).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let access = body["access_token"].as_str().unwrap().to_string();
    assert_eq!(body["token_type"], "Bearer");

    // Single use.
    let (s, _, _) = send(&app, token_request(&code2, SECRET, REDIRECT)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let (s, info, _) = send(&app, userinfo_request(&access)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(info["sub"], id.to_string());
    assert_eq!(info["email"], email);
    assert_eq!(info["email_verified"], true);

    // Expired codes don't work.
    let code3 = format!("code3{short}");
    insert_code(&pool, &code3, id, -1).await;
    let (s, _, _) = send(&app, token_request(&code3, SECRET, REDIRECT)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Suspending the customer stops the panel sign-in at once.
    sqlx::query("UPDATE customers SET status = 'suspended' WHERE id = $1").bind(id).execute(&pool).await.unwrap();
    let (s, _, _) = send(&app, userinfo_request(&access)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    let (s, _, _) = send(&app, userinfo_request("not-a-token")).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    sqlx::query("DELETE FROM customers WHERE id = $1").bind(id).execute(&pool).await.unwrap();
}
