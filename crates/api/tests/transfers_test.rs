//! Handing a service over: who may, what stands in the way, and what goes along.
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
            email: "transfers@vs.test".into(),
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

const PASSWORD: &str = "correct horse battery";

async fn customer(state: &AppState, password: &str) -> (Uuid, String) {
    let id = Uuid::now_v7();
    let tail = id.simple().to_string();
    sqlx::query(
        "INSERT INTO customers (id, external_id, username, name, email, address, city, country, status, email_verified, auth_version, password_hash)
         VALUES ($1, $2, $3, 'Test', $4, 'Street 1', 'Bonn', 'DE', 'active', true, 1, $5)",
    )
    .bind(id)
    .bind(format!("cust_transfer_{tail}"))
    .bind(format!("t_{}", &tail[16..]))
    .bind(format!("{tail}@vs.test"))
    .bind(password)
    .execute(&state.db)
    .await
    .unwrap();
    (id, token(state, id, false, None))
}

/// A running VPS for 10 EUR a month.
async fn vps(state: &AppState, owner: Uuid) -> Uuid {
    let (product, id) = (Uuid::now_v7(), Uuid::now_v7());
    sqlx::query("INSERT INTO products (id, name, category, provider, target, specs, cost, price, setup_fee, stock, user_limit, billing_cycle, hidden)
                 VALUES ($1, $2, 'vps', 'hetzner_cloud', 'cx22', '{}'::jsonb, 1, 10, 0, -1, 0, 'monthly', true)")
        .bind(product)
        .bind(format!("Transfer VPS {}", product.simple()))
        .execute(&state.db)
        .await
        .unwrap();
    sqlx::query("INSERT INTO services (id, customer_id, product_id, name, status, provider_resource_id, price, next_due) VALUES ($1, $2, $3, 'web', 'running', '4711', 10, now() + interval '20 days')")
        .bind(id)
        .bind(owner)
        .bind(product)
        .execute(&state.db)
        .await
        .unwrap();
    id
}

#[tokio::test]
async fn a_service_goes_to_whoever_has_the_code_and_agrees() {
    let state = common::test_app_state().await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let hashed = bcrypt::hash(PASSWORD, 4).unwrap();
    let (old, owner) = customer(&state, &hashed).await;
    let (new, taker) = customer(&state, &hashed).await;
    let id = vps(&state, old).await;
    let path = format!("/api/storefront/services/{id}/transfer");
    let (look, accept) = ("/api/storefront/transfers/look", "/api/storefront/transfers/accept");

    assert_eq!(send(&app, &taker, "POST", &path, Some(json!({ "password": PASSWORD }))).await.0, StatusCode::NOT_FOUND);
    assert_eq!(send(&app, &owner, "POST", &path, Some(json!({ "password": "wrong" }))).await.0, StatusCode::BAD_REQUEST);

    // An unpaid invoice has to be settled first.
    let invoice = Uuid::now_v7();
    sqlx::query("INSERT INTO invoices (id, invoice_number, customer_id, status, subtotal, total, due_date) VALUES ($1, $2, $3, 'pending', 10, 10, CURRENT_DATE)")
        .bind(invoice)
        .bind(format!("INV-T-{}", invoice.simple()))
        .bind(old)
        .execute(&state.db)
        .await
        .unwrap();
    sqlx::query("INSERT INTO invoice_line_items (id, invoice_id, description, quantity, unit_price, total, service_id, sort_order) VALUES ($1, $2, 'VPS', 1, 10, 10, $3, 0)")
        .bind(Uuid::now_v7())
        .bind(invoice)
        .bind(id)
        .execute(&state.db)
        .await
        .unwrap();
    assert_eq!(send(&app, &owner, "GET", &path, None).await.1["blockers"], json!(["invoice"]));
    assert_eq!(send(&app, &owner, "POST", &path, Some(json!({ "password": PASSWORD }))).await.0, StatusCode::BAD_REQUEST);
    sqlx::query("UPDATE invoices SET status = 'paid' WHERE id = $1").bind(invoice).execute(&state.db).await.unwrap();

    let (status, first) = send(&app, &owner, "POST", &path, Some(json!({ "password": PASSWORD }))).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let code = send(&app, &owner, "POST", &path, Some(json!({ "password": PASSWORD }))).await.1["code"].as_str().unwrap().to_string();
    let with = |c: &str| Some(json!({ "code": c }));
    assert_eq!(send(&app, &taker, "POST", look, with(first["code"].as_str().unwrap())).await.0, StatusCode::NOT_FOUND, "an older code is over");
    assert_eq!(send(&app, &owner, "POST", look, with(&code)).await.0, StatusCode::BAD_REQUEST, "it is theirs already");
    let (status, seen) = send(&app, &taker, "POST", look, with(&code.to_lowercase().replace('-', ""))).await;
    assert_eq!((status, seen["name"].as_str(), seen["blocked"].as_bool()), (StatusCode::OK, Some("web"), Some(false)), "{seen}");
    assert!(!seen.to_string().contains(&old.simple().to_string()), "the owner's address is shortened: {seen}");
    let total = seen["total"].as_str().unwrap();

    let yes = |total: &str, agreed: bool| Some(json!({ "code": code, "total": total, "agreed": agreed }));
    assert_eq!(send(&app, &taker, "POST", accept, yes(total, false)).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(send(&app, &taker, "POST", accept, yes("1.00", true)).await.0, StatusCode::BAD_REQUEST, "another price than the one shown");
    sqlx::query("UPDATE customers SET address = '' WHERE id = $1").bind(new).execute(&state.db).await.unwrap();
    assert_eq!(send(&app, &taker, "POST", accept, yes(total, true)).await.0, StatusCode::BAD_REQUEST, "invoices need an address");
    sqlx::query("UPDATE customers SET address = 'Street 2' WHERE id = $1").bind(new).execute(&state.db).await.unwrap();

    // One account may not have more of it than it could buy.
    let product: Uuid = sqlx::query_scalar("UPDATE products SET user_limit = 1 WHERE id = (SELECT product_id FROM services WHERE id = $1) RETURNING id").bind(id).fetch_one(&state.db).await.unwrap();
    let theirs = vps(&state, new).await;
    sqlx::query("UPDATE services SET product_id = $2 WHERE id = $1").bind(theirs).bind(product).execute(&state.db).await.unwrap();
    let (status, said) = send(&app, &taker, "POST", accept, yes(total, true)).await;
    assert_eq!((status, said.to_string().contains("as many")), (StatusCode::BAD_REQUEST, true), "{said}");
    sqlx::query("UPDATE services SET status = 'terminated' WHERE id = $1").bind(theirs).execute(&state.db).await.unwrap();
    // While something is being done to it, it stays where it is.
    let job = Uuid::now_v7();
    sqlx::query("INSERT INTO jobs (id, task, target_api, customer_id, service_id, status) VALUES ($1, 'power_action', 'none', $2, $3, 'in_progress')").bind(job).bind(old).bind(id).execute(&state.db).await.unwrap();
    assert_eq!(send(&app, &taker, "POST", accept, yes(total, true)).await.0, StatusCode::BAD_REQUEST);
    sqlx::query("DELETE FROM jobs WHERE id = $1").bind(job).execute(&state.db).await.unwrap();
    sqlx::query("INSERT INTO partner_addon_grants (customer_id, service_id, expires_at) VALUES ($1, $2, now() + interval '90 days')").bind(old).bind(id).execute(&state.db).await.unwrap();

    // Two clicks at the same moment.
    let (one, two) = tokio::join!(send(&app, &taker, "POST", accept, yes(total, true)), send(&app, &taker, "POST", accept, yes(total, true)));
    let mut both = [one.0, two.0];
    both.sort();
    assert_eq!(both, [StatusCode::OK, StatusCode::NOT_FOUND], "{} {}", one.1, two.1);
    let owner_now: Uuid = sqlx::query_scalar("SELECT customer_id FROM services WHERE id = $1").bind(id).fetch_one(&state.db).await.unwrap();
    assert_eq!(owner_now, new);
    let grant: Uuid = sqlx::query_scalar("SELECT customer_id FROM partner_addon_grants WHERE service_id = $1").bind(id).fetch_one(&state.db).await.unwrap();
    assert_eq!(grant, new, "what came with it goes along");
    let bill: Uuid = sqlx::query_scalar("SELECT customer_id FROM invoices WHERE id = $1").bind(invoice).fetch_one(&state.db).await.unwrap();
    assert_eq!(bill, old, "old invoices stay");
    let service = format!("/api/storefront/services/{id}");
    assert_eq!(send(&app, &owner, "GET", &service, None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(send(&app, &taker, "GET", &service, None).await.0, StatusCode::OK);
    let agreed: i64 = sqlx::query_scalar("SELECT count(*) FROM customer_consents WHERE customer_id = $1 AND service_id = $2 AND consent_type = 'service_transfer'").bind(new).bind(id).fetch_one(&state.db).await.unwrap();
    assert_eq!(agreed, 1);
}

#[tokio::test]
async fn a_withdrawn_or_expired_code_is_worth_nothing() {
    let state = common::test_app_state().await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let hashed = bcrypt::hash(PASSWORD, 4).unwrap();
    let (old, owner) = customer(&state, &hashed).await;
    let (_, taker) = customer(&state, &hashed).await;
    let id = vps(&state, old).await;
    let path = format!("/api/storefront/services/{id}/transfer");
    let look = "/api/storefront/transfers/look";
    let make = || async { send(&app, &owner, "POST", &path, Some(json!({ "password": PASSWORD }))).await.1["code"].as_str().unwrap().to_string() };

    let code = make().await;
    assert_eq!(send(&app, &owner, "DELETE", &path, None).await.0, StatusCode::OK);
    assert_eq!(send(&app, &taker, "POST", look, Some(json!({ "code": code }))).await.0, StatusCode::NOT_FOUND);
    let code = make().await;
    // Something came up after the code was made.
    sqlx::query("UPDATE services SET cancel_at_period_end = true WHERE id = $1").bind(id).execute(&state.db).await.unwrap();
    let seen = send(&app, &taker, "POST", look, Some(json!({ "code": code }))).await.1;
    assert_eq!(seen["blocked"], true, "{seen}");
    let refused = send(&app, &taker, "POST", "/api/storefront/transfers/accept", Some(json!({ "code": code, "total": seen["total"], "agreed": true }))).await;
    assert_eq!(refused.0, StatusCode::BAD_REQUEST, "{}", refused.1);
    sqlx::query("UPDATE service_transfers SET expires_at = now() - interval '1 minute' WHERE service_id = $1").bind(id).execute(&state.db).await.unwrap();
    assert_eq!(send(&app, &taker, "POST", look, Some(json!({ "code": code }))).await.0, StatusCode::NOT_FOUND);
    assert!(send(&app, &owner, "GET", &path, None).await.1["expires_at"].is_null());
}

#[test]
fn neither_support_nor_an_api_key_can_hand_anything_over() {
    use axum::http::Method;
    use vaultscope_api::auth::is_impersonated_route_allowed as support;
    for path in ["/services/x/transfer", "/transfers/look", "/transfers/accept"] {
        assert!(!support(&Method::POST, path), "{path}");
    }
    assert!(!support(&Method::DELETE, "/services/x/transfer"));
}
