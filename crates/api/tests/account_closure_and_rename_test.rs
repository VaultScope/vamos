mod common;

use axum::body::{to_bytes, Body, BodyDataStream};
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

use vaultscope_api::auth::{jwt, Audience, Claims};

fn claims(sub: Uuid, email: &str) -> Claims {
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

async fn send(app: &Router, method: Method, uri: &str, token: &str, body: Value) -> (StatusCode, Value) {
    let (cookie, csrf) = csrf(app).await;
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::COOKIE, cookie)
                .header("x-csrf-token", csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn customer(pool: &sqlx::PgPool, password: &str) -> (Uuid, String) {
    let id = Uuid::now_v7();
    let short = id.simple().to_string()[20..].to_string();
    let email = format!("close-{short}@test.local");
    sqlx::query(
        "INSERT INTO customers (id, external_id, username, name, email, address, postal_code, city, country, status, email_verified, password_hash, auth_version)
         VALUES ($1, $2, $3, 'Closure Test', $4, 'Teststr. 1', '10115', 'Berlin', 'DE', 'active', true, $5, 1)",
    )
    .bind(id)
    .bind(format!("cust_close_{short}"))
    .bind(format!("u_close_{short}"))
    .bind(&email)
    .bind(bcrypt::hash(password, 4).unwrap())
    .execute(pool)
    .await
    .unwrap();
    (id, email)
}

async fn game_service(pool: &sqlx::PgPool, customer_id: Uuid, status: &str) -> Uuid {
    let product_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO products (id, name, category, provider, target, specs, cost, price, setup_fee, stock, user_limit, billing_cycle, hidden)
         VALUES ($1, $2, 'gameserver', 'ocd_engine', 'game', '{}'::jsonb, 1.00, 5.99, 0, -1, 0, 'monthly', false)",
    )
    .bind(product_id)
    .bind(format!("Game 4 GB {}", &product_id.simple().to_string()[24..]))
    .execute(pool)
    .await
    .unwrap();
    let id = Uuid::now_v7();
    sqlx::query(&format!(
        "INSERT INTO services (id, customer_id, product_id, name, status, price) VALUES ($1, $2, $3, 'Game 4 GB (minecraft-paper)', '{status}', 5.99)"
    ))
    .bind(id)
    .bind(customer_id)
    .bind(product_id)
    .execute(pool)
    .await
    .unwrap();
    id
}

#[tokio::test]
async fn customers_can_rename_their_own_services_only() {
    let state = common::test_app_state().await;
    let pool = state.db.clone();
    let (owner, owner_email) = customer(&pool, "pw-owner-123").await;
    let (other, other_email) = customer(&pool, "pw-other-123").await;
    let svc = game_service(&pool, owner, "running").await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let owner_token = jwt::sign(&claims(owner, &owner_email), &state.config.jwt_secret).unwrap();
    let other_token = jwt::sign(&claims(other, &other_email), &state.config.jwt_secret).unwrap();
    let uri = format!("/api/storefront/services/{svc}");

    let (status, body) = send(&app, Method::PATCH, &uri, &owner_token, json!({ "name": "  Survival  " })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["name"], "Survival");
    let stored: String = sqlx::query_scalar("SELECT name FROM services WHERE id = $1").bind(svc).fetch_one(&pool).await.unwrap();
    assert_eq!(stored, "Survival");

    for bad in [json!({ "name": "   " }), json!({ "name": "x".repeat(65) }), json!({ "name": "a\u{0007}b" })] {
        let (status, body) = send(&app, Method::PATCH, &uri, &owner_token, bad).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }

    let (status, _) = send(&app, Method::PATCH, &uri, &other_token, json!({ "name": "Mine now" })).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let gone = game_service(&pool, owner, "terminated").await;
    let (status, _) = send(&app, Method::PATCH, &format!("/api/storefront/services/{gone}"), &owner_token, json!({ "name": "Old" })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn open_invoices_do_not_block_closure_and_stay_collectable() {
    let state = common::test_app_state().await;
    let pool = state.db.clone();
    let (cust, email) = customer(&pool, "pw-close-123").await;

    let mut invoices = Vec::new();
    for status in ["overdue", "paid"] {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO invoices (id, invoice_number, customer_id, status, subtotal, tax_rate, tax_amount, total, issue_date, due_date)
             VALUES ($1, $2, $3, $4::invoice_status, 9.99, 0, 0, 9.99, CURRENT_DATE - 20, CURRENT_DATE - 10)",
        )
        .bind(id)
        .bind(format!("CLOSE-{}", id.simple()))
        .bind(cust)
        .bind(status)
        .execute(&pool)
        .await
        .unwrap();
        invoices.push(id);
    }

    let app = vaultscope_api::routes::build_router(state.clone());
    let token = jwt::sign(&claims(cust, &email), &state.config.jwt_secret).unwrap();
    let (status, body) = send(&app, Method::DELETE, "/api/storefront/profile", &token, json!({ "password": "pw-close-123" })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["open_invoices"], 1);
    assert!(body["message"].as_str().unwrap().contains("1 open invoice remains payable"), "{body}");

    let (open_owner, open_snapshot): (Option<Uuid>, Value) =
        sqlx::query_as("SELECT customer_id, billing_snapshot FROM invoices WHERE id = $1")
            .bind(invoices[0])
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(open_owner, None, "unlinked from the closed account");
    assert_eq!(open_snapshot["contact_email"], email, "open invoice keeps a way to collect it");
    assert_eq!(open_snapshot["city"], "Berlin");

    let paid_snapshot: Value = sqlx::query_scalar("SELECT billing_snapshot FROM invoices WHERE id = $1")
        .bind(invoices[1])
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(paid_snapshot.get("contact_email").is_none(), "paid invoices do not keep the email: {paid_snapshot}");

    let remaining: i64 = sqlx::query_scalar("SELECT count(*) FROM customers WHERE id = $1")
        .bind(cust)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(remaining, 0, "the customer record itself is erased");
}

/// The next event of an open stream, or none within the time.
async fn next(body: &mut BodyDataStream, ms: u64) -> Option<Value> {
    use tokio_stream::StreamExt;
    let part = tokio::time::timeout(std::time::Duration::from_millis(ms), body.next()).await.ok()??;
    let text = String::from_utf8(part.unwrap().to_vec()).unwrap();
    serde_json::from_str(text.lines().find_map(|l| l.strip_prefix("data: "))?).ok()
}

#[tokio::test]
async fn open_dashboards_hear_of_changes_to_their_own_services() {
    let state = common::test_app_state().await;
    let pool = state.db.clone();
    let (_stop, stopped) = tokio::sync::watch::channel(false);
    tokio::spawn(vaultscope_api::service_stream::run(state.config.database_url.clone(), stopped));
    tokio::time::sleep(std::time::Duration::from_millis(700)).await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let (mine, my_email) = customer(&pool, "pw-owner-123").await;
    let (other, other_email) = customer(&pool, "pw-other-123").await;
    let svc = game_service(&pool, mine, "running").await;
    let mut open = Vec::new();
    for (id, email) in [(mine, &my_email), (other, &other_email)] {
        let token = jwt::sign(&claims(id, email), &state.config.jwt_secret).unwrap();
        let request = Request::builder().uri("/api/storefront/services/events").header(header::AUTHORIZATION, format!("Bearer {token}")).body(Body::empty()).unwrap();
        let answer = app.clone().oneshot(request).await.unwrap();
        assert_eq!(answer.status(), StatusCode::OK);
        open.push(answer.into_body().into_data_stream());
    }
    // What nobody sees is not reported.
    sqlx::query("UPDATE services SET updated_at = now() WHERE id = $1").bind(svc).execute(&pool).await.unwrap();
    assert!(next(&mut open[0], 600).await.is_none());
    sqlx::query("UPDATE services SET name = 'Renamed' WHERE id = $1").bind(svc).execute(&pool).await.unwrap();
    assert_eq!(next(&mut open[0], 5000).await, Some(json!({ "service": svc })));
    assert!(next(&mut open[1], 600).await.is_none());
}
