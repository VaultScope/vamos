mod common;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use serde_json::Value;
use tower::ServiceExt;
use uuid::Uuid;

#[tokio::test]
async fn key_info_reports_permissions_types_and_channel_for_any_key() {
    let state = common::test_app_state().await;
    let pool = state.db.clone();
    let id = Uuid::now_v7();
    let short = id.simple().to_string();
    sqlx::query(
        "INSERT INTO customers (id, external_id, username, name, email, status, email_verified, auth_version)
         VALUES ($1, $2, $3, 'Key Test', $4, 'active', true, 1)",
    )
    .bind(id)
    .bind(format!("cust_key_{short}"))
    .bind(format!("u_key_{}", &short[20..]))
    .bind(format!("key-{}@test.local", &short[20..]))
    .execute(&pool)
    .await
    .unwrap();

    // A key with a single narrow permission may still read its own info.
    let raw = format!("vs_live_{}{}", short, "a1b2c3d4e5f60718");
    sqlx::query(
        "INSERT INTO customer_api_keys (customer_id, name, key_prefix, key_hash, scopes, channels)
         VALUES ($1, 'tickets only', $2, $3, ARRAY['support'], ARRAY['api','mcp'])",
    )
    .bind(id)
    .bind(&raw[..16])
    .bind(vaultscope_api::auth::hash_api_key(&raw))
    .execute(&pool)
    .await
    .unwrap();

    let app = vaultscope_api::routes::build_router(state.clone());
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/storefront/api-keys/self")
                .header(header::AUTHORIZATION, format!("Bearer {raw}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(&to_bytes(resp.into_body(), 1 << 20).await.unwrap()).unwrap();
    assert_eq!(body["auth_type"], "api_key");
    assert_eq!(body["name"], "tickets only");
    assert_eq!(body["types"], serde_json::json!(["api", "mcp"]));
    assert_eq!(body["channels"], body["types"]);
    assert_eq!(body["via"], "api");
    assert_eq!(body["scopes"], serde_json::json!(["support"]));
    let perms: Vec<&str> = body["permissions"].as_array().unwrap().iter().filter_map(|v| v.as_str()).collect();
    assert!(perms.contains(&"tickets:write"));
    assert!(!perms.contains(&"orders:create"));

    // A forged MCP header without the gateway secret is not treated as MCP.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/storefront/api-keys/self")
                .header(header::AUTHORIZATION, format!("Bearer {raw}"))
                .header("x-vaultscope-mcp-gateway", "guess")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&to_bytes(resp.into_body(), 1 << 20).await.unwrap()).unwrap();
    assert_eq!(body["via"], "api");

    sqlx::query("DELETE FROM customers WHERE id = $1").bind(id).execute(&pool).await.unwrap();
}
