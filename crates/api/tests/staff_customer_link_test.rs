mod common;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

use vaultscope_api::auth::{jwt, Audience, Claims};

fn admin_token(state: &vaultscope_api::state::AppState, sub: Uuid, email: &str) -> String {
    jwt::sign(
        &Claims {
            sub,
            email: email.to_string(),
            role: "admin".into(),
            audience: Audience::Admin,
            iat: chrono::Utc::now().timestamp(),
            exp: (chrono::Utc::now() + chrono::Duration::hours(1)).timestamp(),
            auth_version: Some(1),
            jti: None,
        },
        &state.config.jwt_secret,
    )
    .unwrap()
}

async fn send(app: &Router, token: &str, method: &str, uri: &str, body: Value) -> (StatusCode, Value) {
    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/api/csrf").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let cookie = resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(|s| s.split(';').next().unwrap_or("").trim().to_string())
        .collect::<Vec<_>>()
        .join("; ");
    let csrf: Value = serde_json::from_slice(&to_bytes(resp.into_body(), 1 << 20).await.unwrap()).unwrap();
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::COOKIE, cookie)
        .header("x-csrf-token", csrf["token"].as_str().unwrap())
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 4 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn insert_customer(pool: &sqlx::PgPool, external_id: &str, hash: &str) -> Uuid {
    let id = Uuid::now_v7();
    let short = id.simple().to_string();
    sqlx::query(
        "INSERT INTO customers (id, external_id, username, name, email, status, email_verified, auth_version, password_hash)
         VALUES ($1, $2, $3, 'Link Test', $4, 'active', true, 1, $5)",
    )
    .bind(id)
    .bind(external_id.replace("{id}", &id.to_string()))
    .bind(format!("u_lnk_{}", &short[18..]))
    .bind(format!("lnk-{}@test.local", &short[20..]))
    .bind(hash)
    .execute(pool)
    .await
    .unwrap();
    id
}

async fn insert_staff(pool: &sqlx::PgPool, role_id: Uuid, external_id: &str) -> (Uuid, String) {
    let id = Uuid::now_v7();
    let tail = id.simple().to_string()[20..].to_string();
    let email = format!("lnkstaff_{tail}@vs.test");
    sqlx::query("INSERT INTO staff (id, external_id, username, email, role_id, auth_version) VALUES ($1, $2, $3, $4, $5, 1)")
        .bind(id)
        .bind(external_id)
        .bind(format!("lnk_{tail}"))
        .bind(&email)
        .bind(role_id)
        .execute(pool)
        .await
        .unwrap();
    (id, email)
}

async fn customer_hash(pool: &sqlx::PgPool, id: Uuid) -> String {
    sqlx::query_scalar("SELECT password_hash FROM customers WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn staff_password_change_does_not_overwrite_a_linked_customers_password() {
    let state = common::test_app_state().await;
    let pool = state.db.clone();
    let app = vaultscope_api::routes::build_router(state.clone());
    let role_id: Uuid = sqlx::query_scalar("SELECT id FROM roles WHERE '*' = ANY(permissions) ORDER BY name LIMIT 1")
        .fetch_one(&pool)
        .await
        .expect("a role with *");

    let (caller, caller_email) = insert_staff(&pool, role_id, &format!("ext_lnk_{}", Uuid::now_v7().simple())).await;
    let tok = admin_token(&state, caller, &caller_email);

    // A regular customer who signed up on their own, linked to a staff row by email.
    let victim = insert_customer(&pool, "cust_lnk_{id}", "victim-original-hash").await;
    let (victim_staff, _) = insert_staff(&pool, role_id, &format!("customer_{victim}")).await;
    let (status, body) = send(
        &app,
        &tok,
        "PUT",
        &format!("/api/admin/staff/{victim_staff}"),
        json!({ "password": "Correct-Horse-Battery-9!" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(customer_hash(&pool, victim).await, "victim-original-hash");

    // A customer account created as the staff member's pair keeps the shared password.
    let paired = insert_customer(&pool, "staff_{id}", "paired-original-hash").await;
    let (paired_staff, _) = insert_staff(&pool, role_id, &format!("customer_{paired}")).await;
    let (status, body) = send(
        &app,
        &tok,
        "PUT",
        &format!("/api/admin/staff/{paired_staff}"),
        json!({ "password": "Correct-Horse-Battery-9!" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_ne!(customer_hash(&pool, paired).await, "paired-original-hash");

    let staff_ids = vec![caller, victim_staff, paired_staff];
    sqlx::query("DELETE FROM activity_log WHERE actor_id = ANY($1)").bind(&staff_ids).execute(&pool).await.ok();
    sqlx::query("DELETE FROM staff WHERE id = ANY($1)").bind(&staff_ids).execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM customers WHERE id = ANY($1)").bind(vec![victim, paired]).execute(&pool).await.unwrap();
}
