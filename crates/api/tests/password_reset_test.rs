mod common;

use std::net::SocketAddr;

use axum::body::{to_bytes, Body};
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

use vaultscope_api::routes::build_router;
use vaultscope_api::routes::password_reset::hash_token;

async fn post(app: &axum::Router, path: &str, body: Value, peer: u8) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    req.extensions_mut().insert(ConnectInfo(SocketAddr::from(([203, 0, 113, peer], 40000))));
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test]
async fn password_reset_is_single_use_expiring_and_enumeration_safe() {
    let state = common::test_app_state().await;
    let pool = state.db.clone();
    let app = build_router(state);

    let id = Uuid::now_v7();
    let short = id.simple().to_string();
    let email = format!("reset-{}@test.local", &short[20..]);
    let old_hash = bcrypt::hash("old-password-1", 4).unwrap();
    sqlx::query(
        "INSERT INTO customers (id, external_id, username, name, email, status, email_verified, password_hash, auth_version)
         VALUES ($1, $2, $3, 'Reset Test', $4, 'active', false, $5, 1)",
    )
    .bind(id)
    .bind(format!("cust_reset_{short}"))
    .bind(format!("u_reset_{}", &short[20..]))
    .bind(&email)
    .bind(&old_hash)
    .execute(&pool)
    .await
    .unwrap();

    // Same answer for a real and an unknown address.
    let (s1, known) = post(&app, "/api/auth/forgot-password", json!({ "email": email.to_uppercase() }), 61).await;
    let (s2, unknown) = post(&app, "/api/auth/forgot-password", json!({ "email": "nobody-here@test.local" }), 61).await;
    assert_eq!((s1, s2), (StatusCode::OK, StatusCode::OK));
    assert_eq!(known, unknown);

    let (first_hash, expires_ok): (Option<String>, bool) = sqlx::query_as(
        "SELECT password_reset_token_hash, password_reset_expires_at BETWEEN now() + interval '55 minutes' AND now() + interval '61 minutes' FROM customers WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(first_hash.as_deref().is_some_and(|h| h.len() == 64));
    assert!(expires_ok);

    // A second request inside the cooldown does not replace the token (no email flood).
    post(&app, "/api/auth/forgot-password", json!({ "email": email }), 61).await;
    let again: Option<String> = sqlx::query_scalar("SELECT password_reset_token_hash FROM customers WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(again, first_hash);

    // Put a token we know in place of the emailed one.
    let token = "ab".repeat(32);
    sqlx::query("UPDATE customers SET password_reset_token_hash = $2 WHERE id = $1")
        .bind(id)
        .bind(hash_token(&token))
        .execute(&pool)
        .await
        .unwrap();

    // Weak password and malformed token are refused without using the token up.
    let (s, _) = post(&app, "/api/auth/reset-password", json!({ "token": token, "new_password": "short" }), 62).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = post(&app, "/api/auth/reset-password", json!({ "token": "not-a-token", "new_password": "new-password-2" }), 62).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let (s, _) = post(&app, "/api/auth/reset-password", json!({ "token": token, "new_password": "new-password-2" }), 62).await;
    assert_eq!(s, StatusCode::OK);
    let (hash, version, verified, leftover): (String, i64, bool, Option<String>) = sqlx::query_as(
        "SELECT password_hash, auth_version::bigint, email_verified, password_reset_token_hash FROM customers WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(bcrypt::verify("new-password-2", &hash).unwrap());
    assert_eq!(version, 2, "existing sessions are signed out");
    assert!(verified);
    assert!(leftover.is_none());

    // The link works once.
    let (s, _) = post(&app, "/api/auth/reset-password", json!({ "token": token, "new_password": "new-password-3" }), 62).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Expired links are refused.
    sqlx::query("UPDATE customers SET password_reset_token_hash = $2, password_reset_expires_at = now() - interval '1 minute' WHERE id = $1")
        .bind(id)
        .bind(hash_token(&token))
        .execute(&pool)
        .await
        .unwrap();
    let (s, _) = post(&app, "/api/auth/reset-password", json!({ "token": token, "new_password": "new-password-3" }), 62).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Suspended accounts cannot be reset.
    sqlx::query("UPDATE customers SET status = 'suspended', password_reset_expires_at = now() + interval '1 hour' WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    let (s, _) = post(&app, "/api/auth/reset-password", json!({ "token": token, "new_password": "new-password-3" }), 62).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let _ = sqlx::query("DELETE FROM activity_log WHERE actor_id = $1").bind(id).execute(&pool).await;
    let _ = sqlx::query("DELETE FROM customers WHERE id = $1").bind(id).execute(&pool).await;
}

#[tokio::test]
async fn customers_linked_to_staff_cannot_self_reset() {
    let state = common::test_app_state().await;
    let pool = state.db.clone();
    let app = build_router(state);

    let id = Uuid::now_v7();
    let short = id.simple().to_string();
    let email = format!("linked-{}@test.local", &short[20..]);
    sqlx::query(
        "INSERT INTO customers (id, external_id, username, name, email, status, email_verified, password_hash, auth_version)
         VALUES ($1, $2, $3, 'Linked', $4, 'active', true, 'x', 1)",
    )
    .bind(id)
    .bind(format!("cust_linked_{short}"))
    .bind(format!("u_linked_{}", &short[20..]))
    .bind(&email)
    .execute(&pool)
    .await
    .unwrap();
    let role_id = Uuid::now_v7();
    sqlx::query("INSERT INTO roles (id, name, permissions, mapped_group) VALUES ($1, $2, ARRAY['services.view']::text[], $3)")
        .bind(role_id)
        .bind(format!("linked-{}", role_id.simple()))
        .bind(format!("grp-linked-{}", role_id.simple()))
        .execute(&pool)
        .await
        .unwrap();
    let staff_id = Uuid::now_v7();
    sqlx::query("INSERT INTO staff (id, external_id, username, email, role_id, auth_version) VALUES ($1, $2, $3, $4, $5, 1)")
        .bind(staff_id)
        .bind(format!("customer_{id}"))
        .bind(format!("st_{}", staff_id.simple()))
        .bind(format!("st-{}@vs.test", &staff_id.simple().to_string()[20..]))
        .bind(role_id)
        .execute(&pool)
        .await
        .unwrap();

    let (s, _) = post(&app, "/api/auth/forgot-password", json!({ "email": email }), 71).await;
    assert_eq!(s, StatusCode::OK, "same neutral answer");
    let stored: Option<String> = sqlx::query_scalar("SELECT password_reset_token_hash FROM customers WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(stored.is_none(), "no link is issued for staff-linked accounts");

    // Even a token planted some other way is refused.
    let token = "cd".repeat(32);
    sqlx::query("UPDATE customers SET password_reset_token_hash = $2, password_reset_expires_at = now() + interval '1 hour' WHERE id = $1")
        .bind(id)
        .bind(hash_token(&token))
        .execute(&pool)
        .await
        .unwrap();
    let (s, _) = post(&app, "/api/auth/reset-password", json!({ "token": token, "new_password": "new-password-9" }), 72).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let _ = sqlx::query("DELETE FROM staff WHERE id = $1").bind(staff_id).execute(&pool).await;
    let _ = sqlx::query("DELETE FROM roles WHERE id = $1").bind(role_id).execute(&pool).await;
    let _ = sqlx::query("DELETE FROM customers WHERE id = $1").bind(id).execute(&pool).await;
}
