//! CAMOS endpoints that failed for staff (inspection of 16.12.2026).

mod common;

use axum::body::{to_bytes, Body};
use axum::http::{header, Method, Request, StatusCode};
use chrono::Utc;
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

use vaultscope_api::auth::{jwt, Audience, Claims};
use vaultscope_api::state::AppState;

async fn insert_staff(pool: &sqlx::PgPool, label: &str, permissions: &[&str]) -> Uuid {
    let id = Uuid::now_v7();
    let short = &id.simple().to_string()[20..];
    let role_id: Uuid = sqlx::query_scalar(
        "INSERT INTO roles (id, name, permissions, mapped_group) VALUES ($1, $2, $3, $2) RETURNING id",
    )
    .bind(Uuid::now_v7())
    .bind(format!("qf_{label}_{short}"))
    .bind(permissions.iter().map(|p| p.to_string()).collect::<Vec<_>>())
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO staff (id, external_id, username, first_name, last_name, email, email_verified, role_id) VALUES ($1, $2, $3, 'Quick', 'Fix', $4, true, $5)",
    )
    .bind(id)
    .bind(format!("qf_{label}_{short}"))
    .bind(format!("qf_{label}_{short}"))
    .bind(format!("qf_{label}_{short}@test.local"))
    .bind(role_id)
    .execute(pool)
    .await
    .unwrap();
    id
}

fn token(state: &AppState, staff: Uuid) -> String {
    jwt::sign(
        &Claims {
            sub: staff,
            email: "qf@test.local".into(),
            role: "admin".into(),
            audience: Audience::Admin,
            iat: Utc::now().timestamp(),
            exp: jwt::new_expiry(),
            auth_version: Some(1),
            jti: None,
        },
        &state.config.jwt_secret,
    )
    .unwrap()
}

async fn call(state: &AppState, staff: Uuid, method: Method, uri: &str, body: Option<Value>) -> (StatusCode, Vec<u8>) {
    let app = vaultscope_api::routes::build_router(state.clone());
    let mut req = Request::builder()
        .method(method.clone())
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {}", token(state, staff)));
    if method != Method::GET {
        let csrf_resp = app
            .clone()
            .oneshot(Request::builder().uri("/api/csrf").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let cookie = csrf_resp
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .map(|v| v.split(';').next().unwrap_or("").to_string())
            .collect::<Vec<_>>()
            .join("; ");
        let csrf_body: Value = serde_json::from_slice(&to_bytes(csrf_resp.into_body(), 1 << 20).await.unwrap()).unwrap();
        req = req
            .header(header::COOKIE, cookie)
            .header("x-csrf-token", csrf_body["token"].as_str().unwrap())
            .header(header::CONTENT_TYPE, "application/json");
    }
    let body = body.map(|b| Body::from(b.to_string())).unwrap_or_else(Body::empty);
    let resp = app.oneshot(req.body(body).unwrap()).await.unwrap();
    let status = resp.status();
    (status, to_bytes(resp.into_body(), 1 << 24).await.unwrap().to_vec())
}

/// `mailboxes.created_at` had no time zone, so reading any mailbox failed with "database error".
#[tokio::test]
async fn db_mailbox_list_reads_rows() {
    let state = common::test_app_state().await;
    let owner = insert_staff(&state.db, "mbx", &["*"]).await;
    sqlx::query("INSERT INTO mailboxes (id, name, host, port, user_name, password) VALUES ($1, 'qf mailbox', 'smtp.test.local', 587, 'u', 'p')")
        .bind(Uuid::now_v7())
        .execute(&state.db)
        .await
        .unwrap();
    let (status, body) = call(&state, owner, Method::GET, "/api/admin/mailboxes", None).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
}

/// The invoice CSV read the enum status into a String.
#[tokio::test]
async fn db_invoice_csv_export_works() {
    let state = common::test_app_state().await;
    let owner = insert_staff(&state.db, "csv", &["*"]).await;
    let (status, body) = call(&state, owner, Method::GET, "/api/admin/dashboard/export/invoices", None).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert!(String::from_utf8_lossy(&body).starts_with("id,invoice_number,total,status\n"));
}

/// Support staff (no `staff.view`) see the dashboard counts but no revenue; billing staff see both.
#[tokio::test]
async fn db_dashboard_stats_for_every_staff_member() {
    let state = common::test_app_state().await;
    let support = insert_staff(&state.db, "sup", &["tickets.view"]).await;
    let (status, body) = call(&state, support, Method::GET, "/api/admin/dashboard/stats", None).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let stats: Value = serde_json::from_slice(&body).unwrap();
    assert!(stats["open_tickets"].is_number());
    assert!(stats["mrr"].is_null(), "support must not see revenue: {stats}");

    let billing = insert_staff(&state.db, "bil", &["billing.view"]).await;
    let (_, body) = call(&state, billing, Method::GET, "/api/admin/dashboard/stats", None).await;
    let stats: Value = serde_json::from_slice(&body).unwrap();
    assert!(stats["mrr"].is_number(), "{stats}");
}

/// Ticket assignee lists load staff names without `staff.view`.
#[tokio::test]
async fn db_staff_directory_for_support() {
    let state = common::test_app_state().await;
    let support = insert_staff(&state.db, "dir", &["tickets.view"]).await;
    let (status, _) = call(&state, support, Method::GET, "/api/admin/staff", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = call(&state, support, Method::GET, "/api/admin/staff/directory", None).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let list: Vec<Value> = serde_json::from_slice(&body).unwrap();
    let me = list.iter().find(|s| s["id"] == json!(support)).expect("own entry");
    assert_eq!(me["first_name"], "Quick");
    assert!(me.get("role_id").is_none() && me.get("last_login_ip").is_none(), "{me}");
}

/// OCD services store `ip:port`; saving the order state with the IP field unchanged must work.
#[tokio::test]
async fn db_order_state_keeps_ocd_ip_with_port() {
    let state = common::test_app_state().await;
    let owner = insert_staff(&state.db, "ord", &["*"]).await;
    let customer = Uuid::now_v7();
    let short = &customer.simple().to_string()[20..];
    sqlx::query("INSERT INTO customers (id, external_id, username, name, email, status, email_verified) VALUES ($1, $2, $3, 'QF', $4, 'active', true)")
        .bind(customer)
        .bind(format!("customer_{customer}"))
        .bind(format!("qf_{short}"))
        .bind(format!("qf_{short}@test.local"))
        .execute(&state.db)
        .await
        .unwrap();
    let product: Uuid = sqlx::query_scalar("SELECT id FROM products ORDER BY created_at LIMIT 1").fetch_one(&state.db).await.unwrap();
    let service = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO services (id, customer_id, product_id, name, status, provider_resource_id, ip, hostname, config, price)
         VALUES ($1, $2, $3, 'qf app', 'running', 'pelican-1:abc', '176.9.0.167:3002', $4, '{}', 0)",
    )
    .bind(service)
    .bind(customer)
    .bind(product)
    .bind(format!("srv-{short}"))
    .execute(&state.db)
    .await
    .unwrap();

    let uri = format!("/api/admin/services/{service}/order-state");
    let (status, body) = call(
        &state,
        owner,
        Method::PATCH,
        &uri,
        Some(json!({ "order_state": "active", "order_state_note": "ok", "ip": "176.9.0.167:3002", "notify_customer": false })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let ip: String = sqlx::query_scalar("SELECT ip FROM services WHERE id = $1").bind(service).fetch_one(&state.db).await.unwrap();
    assert_eq!(ip, "176.9.0.167:3002");

    // A new, invalid value is still rejected.
    let (status, _) = call(&state, owner, Method::PATCH, &uri, Some(json!({ "order_state": "active", "ip": "not-an-ip" }))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}
