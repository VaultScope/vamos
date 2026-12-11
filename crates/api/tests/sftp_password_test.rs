mod common;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

use vaultscope_api::auth::{jwt, Audience, Claims};

fn make_token(sub: Uuid, email: &str) -> Claims {
    Claims {
        sub,
        email: email.to_string(),
        role: "customer".to_string(),
        audience: Audience::Storefront,
        iat: chrono::Utc::now().timestamp(),
        exp: jwt::new_expiry(),
        auth_version: Some(1),
        jti: None,
    }
}

async fn csrf(app: &Router) -> (String, String) {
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
    let body: Value = serde_json::from_slice(&to_bytes(resp.into_body(), 1 << 20).await.unwrap()).unwrap();
    (cookie, body["token"].as_str().unwrap().to_string())
}

async fn post(app: &Router, token: &str, password: &str) -> (StatusCode, Value) {
    let (cookie, csrf) = csrf(app).await;
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/storefront/profile/sftp-password")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::COOKIE, cookie)
                .header("x-csrf-token", csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "current_password": password }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test]
async fn sftp_password_needs_current_password_and_is_rate_limited() {
    let state = common::test_app_state().await;
    let pool = state.db.clone();
    let id = Uuid::now_v7();
    let short = id.simple().to_string();
    let email = format!("sftp-{}@test.local", &short[20..]);
    let hash = bcrypt::hash("correct horse battery", 4).unwrap();
    sqlx::query(
        "INSERT INTO customers (id, external_id, username, name, email, status, email_verified, password_hash, auth_version)
         VALUES ($1, $2, $3, 'SFTP Test', $4, 'active', true, $5, 1)",
    )
    .bind(id)
    .bind(format!("cust_sftp_{short}"))
    .bind(format!("u_sftp_{}", &short[20..]))
    .bind(&email)
    .bind(&hash)
    .execute(&pool)
    .await
    .unwrap();

    let token = jwt::sign(&make_token(id, &email), &state.config.jwt_secret).unwrap();
    let app = vaultscope_api::routes::build_router(state.clone());

    // Wrong password: refused and counted.
    let (status, body) = post(&app, &token, "wrong password").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body.to_string().contains("incorrect"), "{body}");

    // Right password, but the test config has no live OCD Panel: fails without recording a change.
    let (status, _) = post(&app, &token, "correct horse battery").await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    let recorded: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM activity_log WHERE actor_id = $1 AND action = 'security.sftp_password'",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(recorded, 0);

    // Five changes in the last hour: the sixth is refused before the panel is called.
    for _ in 0..5 {
        vaultscope_api::activity::record(
            &pool,
            Some(id),
            vaultscope_db::models::ActorType::Customer,
            &email,
            "security",
            "security.sftp_password",
            &id.to_string(),
            "SFTP password changed",
        )
        .await
        .unwrap();
    }
    let (status, body) = post(&app, &token, "correct horse battery").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.to_string().contains("Too many"), "{body}");

    // Ten wrong passwords in an hour lock the form, even with the right password.
    sqlx::query("DELETE FROM activity_log WHERE actor_id = $1").bind(id).execute(&pool).await.unwrap();
    for _ in 0..10 {
        let (status, _) = post(&app, &token, "guess").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    let (status, body) = post(&app, &token, "correct horse battery").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.to_string().contains("Too many"), "{body}");

    // Accounts without a VaultScope password cannot set one this way.
    sqlx::query("UPDATE customers SET password_hash = NULL WHERE id = $1").bind(id).execute(&pool).await.unwrap();
    let (status, body) = post(&app, &token, "").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.to_string().contains("password first"), "{body}");

    sqlx::query("DELETE FROM activity_log WHERE actor_id = $1").bind(id).execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM customers WHERE id = $1").bind(id).execute(&pool).await.unwrap();
}
