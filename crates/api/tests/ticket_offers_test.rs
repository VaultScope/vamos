//! Offers in tickets: who sends them, who decides, and the invoice that follows.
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

fn token(state: &AppState, sub: Uuid, admin: bool, jti: Option<String>) -> String {
    jwt::sign(
        &Claims {
            sub,
            email: "offers@vs.test".into(),
            role: if admin { "admin".into() } else { "customer".into() },
            audience: if admin { Audience::Admin } else { Audience::Storefront },
            iat: Utc::now().timestamp(),
            exp: (Utc::now() + Duration::hours(1)).timestamp(),
            auth_version: Some(1),
            jti,
        },
        &state.config.jwt_secret,
    )
    .unwrap()
}

async fn send(app: &Router, token: &str, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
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
    let req = req.body(body.map(|b| Body::from(b.to_string())).unwrap_or_else(Body::empty)).unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 8 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}


async fn staff(state: &AppState, permissions: &[&str]) -> String {
    let (role, id) = (Uuid::now_v7(), Uuid::now_v7());
    let tail = id.simple().to_string();
    let all: Vec<String> = permissions.iter().map(|p| p.to_string()).collect();
    sqlx::query("INSERT INTO roles (id, name, permissions, mapped_group) VALUES ($1, $2, $3, $2)").bind(role).bind(format!("offers-{tail}")).bind(all).execute(&state.db).await.unwrap();
    sqlx::query("INSERT INTO staff (id, external_id, username, email, role_id, auth_version) VALUES ($1, $2, $3, $4, $5, 1)")
        .bind(id)
        .bind(format!("ext_{tail}"))
        .bind(format!("s_{}", &tail[16..]))
        .bind(format!("staff_{tail}@vs.test"))
        .bind(role)
        .execute(&state.db)
        .await
        .unwrap();
    token(state, id, true, None)
}

/// A customer with a ticket.
async fn customer(state: &AppState) -> (Uuid, String, Uuid) {
    let (id, ticket) = (Uuid::now_v7(), Uuid::now_v7());
    let tail = id.simple().to_string();
    sqlx::query(
        "INSERT INTO customers (id, external_id, username, name, email, status, email_verified, auth_version)
         VALUES ($1, $2, $3, 'Test', $4, 'active', true, 1)",
    )
    .bind(id)
    .bind(format!("cust_offer_{tail}"))
    .bind(format!("o_{}", &tail[16..]))
    .bind(format!("{tail}@vs.test"))
    .execute(&state.db)
    .await
    .unwrap();
    sqlx::query("INSERT INTO tickets (id, ticket_number, customer_id, category, subject, status, priority) VALUES ($1, $2, $3, 'support', 'Move my shop', 'open', 'normal')")
        .bind(ticket)
        .bind(format!("TKT-{}", &tail[16..]))
        .bind(id)
        .execute(&state.db)
        .await
        .unwrap();
    (id, token(state, id, false, None), ticket)
}

#[tokio::test]
async fn a_customer_accepts_an_offer_once_and_gets_the_invoice() {
    let state = common::test_app_state().await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let (id, tok, ticket) = customer(&state).await;
    let (_, stranger, _) = customer(&state).await;
    let boss = staff(&state, &["tickets.view", "tickets.reply", "invoices.create"]).await;
    let helper = staff(&state, &["tickets.view", "tickets.reply"]).await;
    let admin = format!("/api/admin/tickets/{ticket}/offers");
    let mine = format!("/api/storefront/tickets/{ticket}");
    let paid = json!({ "title": "Moving the shop", "text": "We move it for you.", "net": "49.90" });

    // A price needs the right to make invoices, a question doesn't.
    assert_eq!(send(&app, &helper, "POST", &admin, Some(paid.clone())).await.0, StatusCode::FORBIDDEN);
    for wrong in [json!({ "title": " ", "text": "x" }), json!({ "title": "x", "text": "" }), json!({ "title": "x", "text": "x", "net": "-1" }), json!({ "title": "x", "text": "x", "net": "10001" }), json!({ "title": "x", "text": "x", "valid_days": 0 })] {
        assert_eq!(send(&app, &boss, "POST", &admin, Some(wrong.clone())).await.0, StatusCode::BAD_REQUEST, "{wrong}");
    }
    let (status, offer) = send(&app, &boss, "POST", &admin, Some(paid)).await;
    assert_eq!(status, StatusCode::OK, "{offer}");
    let total = offer["total"].as_str().unwrap().to_string();

    let seen = send(&app, &tok, "GET", &mine, None).await.1;
    assert_eq!((seen["ticket"]["status"].as_str(), seen["offers"][0]["state"].as_str()), (Some("waiting_customer"), Some("open")), "{seen}");
    assert_eq!(seen["offers"][0]["message_id"], seen["messages"][0]["id"]);

    let yes = format!("{mine}/offers/{}", offer["id"].as_str().unwrap());
    assert_eq!(send(&app, &stranger, "POST", &yes, Some(json!({ "accept": true, "total": total }))).await.0, StatusCode::NOT_FOUND);
    assert_eq!(send(&app, &tok, "POST", &yes, Some(json!({ "accept": true }))).await.0, StatusCode::BAD_REQUEST, "the price must be known");
    // Two clicks at the same moment.
    let body = || Some(json!({ "accept": true, "total": total }));
    let (one, two) = tokio::join!(send(&app, &tok, "POST", &yes, body()), send(&app, &tok, "POST", &yes, body()));
    let mut both = [one.0, two.0];
    both.sort();
    assert_eq!(both, [StatusCode::OK, StatusCode::BAD_REQUEST]);
    let bills: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT i.status::text, i.total::text, l.description FROM invoices i JOIN invoice_line_items l ON l.invoice_id = i.id WHERE i.customer_id = $1 AND l.service_id IS NULL",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await
    .unwrap();
    assert_eq!(bills, [("pending".to_string(), total, "Moving the shop".to_string())]);
    let seen = send(&app, &tok, "GET", &mine, None).await.1;
    assert_eq!((seen["ticket"]["status"].as_str(), seen["offers"][0]["state"].as_str()), (Some("open"), Some("accepted")));
    assert!(seen["offers"][0]["invoice_id"].is_string());
    let withdraw = format!("{admin}/{}/withdraw", offer["id"].as_str().unwrap());
    assert_eq!(send(&app, &boss, "POST", &withdraw, None).await.0, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn questions_cost_nothing_and_offers_end() {
    let state = common::test_app_state().await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let (id, tok, ticket) = customer(&state).await;
    let helper = staff(&state, &["tickets.view", "tickets.reply"]).await;
    let admin = format!("/api/admin/tickets/{ticket}/offers");
    let mut made = vec![];
    for title in ["Restart tonight", "Too late", "Never mind", "No thanks"] {
        let (status, offer) = send(&app, &helper, "POST", &admin, Some(json!({ "title": title, "text": "May we?" }))).await;
        assert_eq!(status, StatusCode::OK, "{offer}");
        made.push(offer["id"].as_str().unwrap().to_string());
    }
    let say = |n: usize, accept: bool| {
        let (app, tok, uri) = (app.clone(), tok.clone(), format!("/api/storefront/tickets/{ticket}/offers/{}", made[n]));
        async move { send(&app, &tok, "POST", &uri, Some(json!({ "accept": accept }))).await }
    };
    let (status, now) = say(0, true).await;
    assert_eq!((status, now["state"].as_str(), now["invoice_id"].is_null()), (StatusCode::OK, Some("accepted"), true), "{now}");
    sqlx::query("UPDATE ticket_offers SET valid_until = now() - interval '1 minute' WHERE id = $1::uuid").bind(&made[1]).execute(&state.db).await.unwrap();
    assert_eq!(say(1, true).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(send(&app, &helper, "POST", &format!("{admin}/{}/withdraw", made[2]), None).await.0, StatusCode::OK);
    assert_eq!(say(2, true).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(say(3, false).await.1["state"], "declined");
    let states: Vec<String> = send(&app, &helper, "GET", &admin, None).await.1.as_array().unwrap().iter().map(|o| o["state"].as_str().unwrap().to_string()).collect();
    assert_eq!(states, ["accepted", "open", "withdrawn", "declined"]);

    // An API key can read the ticket, but not agree to anything.
    let raw = format!("vs_live_{}", Uuid::new_v4().simple());
    sqlx::query("INSERT INTO customer_api_keys (customer_id, name, key_prefix, key_hash, scopes, channels) VALUES ($1, 'k', $2, $3, ARRAY['full'], ARRAY['api'])")
        .bind(id)
        .bind(&raw[..16])
        .bind(vaultscope_api::auth::hash_api_key(&raw))
        .execute(&state.db)
        .await
        .unwrap();
    assert_eq!(send(&app, &raw, "GET", &format!("/api/storefront/tickets/{ticket}"), None).await.0, StatusCode::OK);
    assert_eq!(send(&app, &raw, "POST", &format!("/api/storefront/tickets/{ticket}/offers/{}", made[1]), Some(json!({ "accept": false }))).await.0, StatusCode::FORBIDDEN);
}

/// The address lines of an invoice's PDF.
async fn pdf(app: &Router, token: &str, invoice: &str) -> String {
    let request = Request::builder().uri(format!("/api/storefront/invoices/{invoice}/pdf")).header(header::AUTHORIZATION, format!("Bearer {token}")).body(Body::empty()).unwrap();
    let answer = app.clone().oneshot(request).await.unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    String::from_utf8_lossy(&to_bytes(answer.into_body(), 8 << 20).await.unwrap()).into_owned()
}

#[tokio::test]
async fn an_invoice_keeps_the_address_it_was_issued_with() {
    let state = common::test_app_state().await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let boss = staff(&state, &["*"]).await;
    let (id, me, _) = customer(&state).await;
    let lives = |street: &'static str, company: &'static str| {
        sqlx::query("UPDATE customers SET address = $2, company = $3, postal_code = '10115', city = 'Berlin', country = 'Germany' WHERE id = $1").bind(id).bind(street).bind(company).execute(&state.db)
    };
    lives("First Street 1", "").await.unwrap();
    let new = json!({ "customer_id": id, "due_date": "2030-01-01", "tax_rate": "0", "line_items": [{ "description": "Setup", "quantity": 1, "unit_price": "10.00" }] });
    let (status, draft) = send(&app, &boss, "POST", "/api/admin/invoices", Some(new)).await;
    assert_eq!(status, StatusCode::OK, "{draft}");
    let invoice = draft["id"].as_str().unwrap();

    // A draft follows the customer, an issued invoice doesn't.
    lives("Second Street 2", "").await.unwrap();
    assert_eq!(send(&app, &boss, "POST", &format!("/api/admin/invoices/{invoice}/send"), None).await.0, StatusCode::OK);
    lives("Third Street 3", "Later GmbH").await.unwrap();
    let text = pdf(&app, &me, invoice).await;
    assert!(text.contains("Second Street 2") && !text.contains("Third Street") && !text.contains("Later GmbH"), "{text}");

    // What was missing then is filled in from today.
    sqlx::query("UPDATE invoices SET billing_snapshot = billing_snapshot || '{\"address_line1\": \"\"}' WHERE id = $1::uuid").bind(invoice).execute(&state.db).await.unwrap();
    assert!(pdf(&app, &me, invoice).await.contains("Third Street 3"));
}
