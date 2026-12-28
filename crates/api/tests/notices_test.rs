//! Notices: who sees which one, hiding them, and who may write them.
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
            email: "notices@vs.test".into(),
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

/// A customer, with a service of this category and location if one is given.
async fn customer(state: &AppState, service: Option<(&str, &str)>) -> Uuid {
    let id = Uuid::now_v7();
    let tail = id.simple().to_string();
    sqlx::query(
        "INSERT INTO customers (id, external_id, username, name, email, status, email_verified, auth_version, created_at)
         VALUES ($1, $2, $3, 'Test', $4, 'active', true, 1, now() - interval '30 days')",
    )
    .bind(id)
    .bind(format!("cust_notice_{tail}"))
    .bind(format!("n_{}", &tail[16..]))
    .bind(format!("{tail}@vs.test"))
    .execute(&state.db)
    .await
    .unwrap();
    if let Some((category, location)) = service {
        let product = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO products (id, name, category, provider, target, specs, cost, price, stock, hidden)
             VALUES ($1, $2, $3, 'test', 'x', $4, 0, 1, 1, true)",
        )
        .bind(product)
        .bind(format!("Plan {tail}"))
        .bind(category)
        .bind(json!({ "location": location }))
        .execute(&state.db)
        .await
        .unwrap();
        sqlx::query("INSERT INTO services (id, customer_id, product_id, name, status, config, price) VALUES ($1, $2, $3, 'x', 'running', '{}', 1)")
            .bind(Uuid::now_v7())
            .bind(id)
            .bind(product)
            .execute(&state.db)
            .await
            .unwrap();
    }
    id
}

async fn staff(state: &AppState, permission: &str) -> String {
    let (role, id) = (Uuid::now_v7(), Uuid::now_v7());
    let tail = id.simple().to_string();
    sqlx::query("INSERT INTO roles (id, name, permissions, mapped_group) VALUES ($1, $2, $3, $2)")
        .bind(role)
        .bind(format!("notices-{tail}"))
        .bind(vec![permission.to_string()])
        .execute(&state.db)
        .await
        .unwrap();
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

const ADMIN: &str = "/api/admin/notices";
const MINE: &str = "/api/storefront/notices";

fn notice(title: &str, more: Value) -> Option<Value> {
    let mut n = json!({ "title_en": title, "title_de": title, "icon": "wrench", "color": "amber" });
    n.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
    Some(n)
}

async fn write(app: &Router, staff: &str, title: &str, more: Value) -> String {
    let (status, made) = send(app, staff, "POST", ADMIN, notice(title, more)).await;
    assert_eq!(status, StatusCode::OK, "{made}");
    made["id"].as_str().unwrap().to_string()
}

/// The notices that this account gets, of those written by this test.
async fn seen(app: &Router, token: &str, of: &[&String]) -> Vec<Value> {
    let (status, all) = send(app, token, "GET", MINE, None).await;
    assert_eq!(status, StatusCode::OK, "{all}");
    all.as_array().unwrap().iter().filter(|n| of.iter().any(|id| n["id"] == id.as_str())).cloned().collect()
}

#[tokio::test]
async fn a_notice_reaches_whom_it_is_for() {
    let state = common::test_app_state().await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let writer = staff(&state, "notices.manage").await;
    let vps = token(&state, customer(&state, Some(("vps", "fsn1"))).await, false, None);
    let server = token(&state, customer(&state, Some(("dedicated", "Amsterdam, NL"))).await, false, None);
    let nobody = token(&state, customer(&state, None).await, false, None);

    let all = write(&app, &writer, "For all", json!({})).await;
    let cloud = write(&app, &writer, "VPS", json!({ "categories": ["vps"], "places": ["Falkenstein"] })).await;
    let elsewhere = write(&app, &writer, "Elsewhere", json!({ "categories": ["vps"], "places": ["Amsterdam"] })).await;
    let later = write(&app, &writer, "Later", json!({ "starts_at": Utc::now() + Duration::days(1) })).await;
    let of = [&all, &cloud, &elsewhere, &later];
    let titles = |list: Vec<Value>| list.iter().map(|n| n["title_en"].as_str().unwrap().to_string()).collect::<Vec<_>>();

    assert_eq!(titles(seen(&app, &vps, &of).await), ["VPS", "For all"]);
    assert_eq!(titles(seen(&app, &server, &of).await), ["For all"]);
    assert_eq!(titles(seen(&app, &nobody, &of).await), ["For all"]);

    // Which service it is about. A notice for everybody is about none.
    let (_, hit) = send(&app, &vps, "GET", &format!("{MINE}/services"), None).await;
    let about = |id: &str| hit[0]["notices"].as_array().unwrap().iter().any(|n| n == id);
    assert_eq!((hit.as_array().unwrap().len(), about(&cloud), about(&all), about(&elsewhere)), (1, true, false, false), "{hit}");
    assert_eq!(hit[0]["down_since"], Value::Null);

    // Ended: still in the list, no longer current. Deleted: gone.
    assert_eq!(send(&app, &writer, "POST", &format!("{ADMIN}/{all}/end"), None).await.0, StatusCode::OK);
    assert_eq!(send(&app, &writer, "POST", &format!("{ADMIN}/{all}/end"), None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(send(&app, &writer, "POST", &format!("{ADMIN}/{later}/end"), None).await.0, StatusCode::NOT_FOUND);
    let left = seen(&app, &server, &of).await;
    assert_eq!((left.len(), left[0]["current"].as_bool()), (1, Some(false)));
    sqlx::query("UPDATE notices SET starts_at = now() - interval '60 days', ends_at = now() - interval '40 days' WHERE id = $1::uuid")
        .bind(&all)
        .execute(&state.db)
        .await
        .unwrap();
    assert!(seen(&app, &server, &of).await.is_empty(), "it was over before the account existed");

    let (_, reach) = send(&app, &writer, "POST", &format!("{ADMIN}/reach"), Some(json!({ "places": ["Nowhere"] }))).await;
    assert_eq!(reach["customers"], 0);
    let (_, options) = send(&app, &writer, "GET", &format!("{ADMIN}/audience"), None).await;
    assert!(options["places"].as_array().unwrap().iter().any(|p| p == "Falkenstein"), "{options}");
    for id in of {
        assert_eq!(send(&app, &writer, "DELETE", &format!("{ADMIN}/{id}"), None).await.0, StatusCode::OK);
    }
    assert!(seen(&app, &vps, &of).await.is_empty());
}

#[tokio::test]
async fn hiding_one_is_up_to_the_customer() {
    let state = common::test_app_state().await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let writer = staff(&state, "notices.manage").await;
    let (ada, ben) = (customer(&state, None).await, customer(&state, None).await);
    let (own, other) = (token(&state, ada, false, None), token(&state, ben, false, None));
    let support = token(&state, ada, false, Some(format!("impersonate:{}:{}", Uuid::now_v7(), Uuid::now_v7())));

    let id = write(&app, &writer, "Hide me", json!({})).await;
    let hide = format!("{MINE}/{id}/hidden");
    let is_hidden = |list: Vec<Value>| list[0]["hidden"].as_bool().unwrap();

    assert_eq!(seen(&app, &support, &[&id]).await.len(), 1);
    assert_eq!(send(&app, &support, "PUT", &hide, None).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&app, &own, "PUT", &hide, None).await.0, StatusCode::OK);
    assert_eq!(send(&app, &own, "PUT", &hide, None).await.0, StatusCode::OK);
    assert!(is_hidden(seen(&app, &own, &[&id]).await));
    assert!(!is_hidden(seen(&app, &other, &[&id]).await));
    let (_, list) = send(&app, &writer, "GET", ADMIN, None).await;
    let entry = list.as_array().unwrap().iter().find(|n| n["id"] == id.as_str()).unwrap();
    assert_eq!((entry["hidden_by"].as_i64(), entry["state"].as_str()), (Some(1), Some("on")));

    assert_eq!(send(&app, &own, "DELETE", &hide, None).await.0, StatusCode::OK);
    assert!(!is_hidden(seen(&app, &own, &[&id]).await));
    let unknown = format!("{MINE}/{}/hidden", Uuid::now_v7());
    assert_eq!(send(&app, &own, "PUT", &unknown, None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(send(&app, "", "GET", MINE, None).await.0, StatusCode::UNAUTHORIZED);
    send(&app, &writer, "DELETE", &format!("{ADMIN}/{id}"), None).await;
}

#[tokio::test]
async fn writing_takes_the_permission_and_a_complete_notice() {
    let state = common::test_app_state().await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let writer = staff(&state, "notices.manage").await;
    let inbox_only = staff(&state, "notifications.manage").await;
    let person = token(&state, customer(&state, None).await, false, None);
    for who in [&inbox_only, &person] {
        assert_eq!(send(&app, who, "GET", ADMIN, None).await.0, StatusCode::FORBIDDEN);
        assert_eq!(send(&app, who, "POST", ADMIN, notice("No", json!({}))).await.0, StatusCode::FORBIDDEN);
    }
    let now = Utc::now();
    for wrong in [
        json!({ "title_de": " " }),
        json!({ "text_en": "Only in English" }),
        json!({ "link": "javascript:alert(1)", "link_en": "Go", "link_de": "Los" }),
        json!({ "link": "/dashboard" }),
        json!({ "icon": "skull" }),
        json!({ "color": "pink" }),
        json!({ "categories": ["cars"] }),
        json!({ "ends_at": now - Duration::hours(1) }),
        json!({ "starts_at": now + Duration::hours(2), "ends_at": now + Duration::hours(1) }),
    ] {
        let (status, said) = send(&app, &writer, "POST", ADMIN, notice("Wrong", wrong.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{wrong}: {said}");
    }

    let id = write(&app, &writer, "First", json!({ "text_en": "a", "text_de": "b", "link": "/dashboard/billing", "link_en": "Go", "link_de": "Los" })).await;
    let one = format!("{ADMIN}/{id}");
    let (status, changed) = send(&app, &writer, "PUT", &one, notice("Second", json!({ "color": "red" }))).await;
    assert_eq!((status, changed["title_en"].as_str(), changed["color"].as_str()), (StatusCode::OK, Some("Second"), Some("red")));
    assert!(changed["link"].is_null() && changed["link_en"].is_null());
    let missing = format!("{ADMIN}/{}", Uuid::now_v7());
    assert_eq!(send(&app, &writer, "PUT", &missing, notice("Third", json!({}))).await.0, StatusCode::NOT_FOUND);
    send(&app, &writer, "DELETE", &one, None).await;
}
