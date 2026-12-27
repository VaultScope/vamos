//! Sessions: seeing where one is signed in, ending one of them, and ending all others.
mod common;

use std::net::SocketAddr;

use axum::body::{to_bytes, Body};
use axum::extract::ConnectInfo;
use axum::http::{header, Request, StatusCode};
use axum::Router;
use chrono::{Duration, Utc};
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

use vaultscope_api::auth::{jwt, Audience, Claims};
use vaultscope_api::routes::build_router;
use vaultscope_api::state::AppState;

const PASSWORD: &str = "CorrectHorse123!";
const FIREFOX: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:143.0) Gecko/20100101 Firefox/143.0";
const IPHONE: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Mobile/15E148 Safari/604.1";

async fn customer(db: &PgPool) -> (Uuid, String) {
    let id = Uuid::now_v7();
    let email = format!("sessions-{}@vs.test", id.simple());
    sqlx::query("INSERT INTO customers (id, external_id, username, name, email, email_verified, password_hash) VALUES ($1, $2, $3, 'Sessions', $4, true, $5)")
        .bind(id)
        .bind(format!("ses_{}", id.simple()))
        .bind(format!("ses{}", &id.simple().to_string()[20..]))
        .bind(&email)
        .bind(bcrypt::hash(PASSWORD, 4).unwrap())
        .execute(db)
        .await
        .unwrap();
    (id, email)
}

/// Every caller has its own address, so that the limits for signing in don't count them together.
async fn send(app: &Router, token: &str, agent: &str, ip: [u8; 4], method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(uri).header(header::CONTENT_TYPE, "application/json").header(header::USER_AGENT, agent);
    if !token.is_empty() {
        req = req.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let mut req = req.body(body.map(|b| Body::from(b.to_string())).unwrap_or_else(Body::empty)).unwrap();
    req.extensions_mut().insert(ConnectInfo(SocketAddr::from((ip, 40000))));
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

const A: [u8; 4] = [203, 0, 113, 21];
const B: [u8; 4] = [203, 0, 113, 22];
const LIST: &str = "/api/storefront/sessions";
const PROFILE: &str = "/api/storefront/profile";

async fn sign_in(app: &Router, email: &str, agent: &str, ip: [u8; 4]) -> String {
    let (status, body) = send(app, "", agent, ip, "POST", "/api/auth/login", Some(json!({ "email": email, "password": PASSWORD, "audience": "storefront" }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["token"].as_str().unwrap().to_string()
}

fn token(state: &AppState, sub: Uuid, jti: Option<String>) -> String {
    let claims = Claims {
        sub,
        email: "sessions@vs.test".into(),
        role: "customer".into(),
        audience: Audience::Storefront,
        iat: Utc::now().timestamp(),
        exp: (Utc::now() + Duration::hours(1)).timestamp(),
        auth_version: Some(1),
        jti,
    };
    jwt::sign(&claims, &state.config.jwt_secret).unwrap()
}

#[tokio::test]
async fn one_session_ends_without_the_others() {
    let state = common::test_app_state().await;
    let app = build_router(state.clone());
    let (_, email) = customer(&state.db).await;
    let (_, stranger) = customer(&state.db).await;
    let desk = sign_in(&app, &email, FIREFOX, A).await;
    let phone = sign_in(&app, &email, IPHONE, B).await;
    // The phone has not asked for anything yet, and is known all the same.
    let (status, list) = send(&app, &desk, FIREFOX, A, "GET", LIST, None).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    let list = list.as_array().unwrap();
    assert_eq!(list.len(), 2, "{list:?}");
    let own = list.iter().find(|s| s["current"] == true).unwrap();
    let other = list.iter().find(|s| s["current"] == false).unwrap();
    assert_eq!((&own["browser"], &own["system"], &own["ip"], &own["method"]), (&json!("Firefox"), &json!("Linux"), &json!("203.0.113.21"), &json!("password")));
    assert_eq!((&other["browser"], &other["system"], &other["ip"]), (&json!("Safari"), &json!("iOS"), &json!("203.0.113.22")));

    // Nobody ends the session of someone else.
    let foreign = sign_in(&app, &stranger, FIREFOX, A).await;
    let one = format!("{LIST}/{}", other["id"].as_str().unwrap());
    assert_eq!(send(&app, &foreign, FIREFOX, A, "DELETE", &one, None).await.0, StatusCode::NOT_FOUND);

    assert_eq!(send(&app, &desk, FIREFOX, A, "DELETE", &one, None).await.0, StatusCode::OK);
    assert_eq!(send(&app, &phone, IPHONE, B, "GET", PROFILE, None).await.0, StatusCode::UNAUTHORIZED);
    // Asking again must not bring it back.
    assert_eq!(send(&app, &phone, IPHONE, B, "GET", PROFILE, None).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(send(&app, &desk, FIREFOX, A, "GET", LIST, None).await.1.as_array().unwrap().len(), 1);
    assert_eq!(send(&app, &desk, FIREFOX, A, "DELETE", &one, None).await.0, StatusCode::NOT_FOUND);
    // What it said about the device is gone.
    let left: (Option<String>, Option<String>) = sqlx::query_as("SELECT ip, browser FROM customer_sessions WHERE id = $1").bind(Uuid::parse_str(other["id"].as_str().unwrap()).unwrap()).fetch_one(&state.db).await.unwrap();
    assert_eq!(left, (None, None));
}

#[tokio::test]
async fn signing_out_leaves_the_others_in_and_everywhere_else_ends_them() {
    let state = common::test_app_state().await;
    let app = build_router(state.clone());
    let (id, email) = customer(&state.db).await;
    let ip = [203, 0, 113, 23];
    let desk = sign_in(&app, &email, FIREFOX, ip).await;
    let phone = sign_in(&app, &email, IPHONE, ip).await;
    let third = sign_in(&app, &email, IPHONE, ip).await;

    assert_eq!(send(&app, &third, IPHONE, ip, "POST", "/api/auth/logout", None).await.0, StatusCode::OK);
    assert_eq!(send(&app, &third, IPHONE, ip, "GET", PROFILE, None).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(send(&app, &phone, IPHONE, ip, "GET", PROFILE, None).await.0, StatusCode::OK);

    // One that never made it into the table ends as well.
    let unseen = token(&state, id, Some(Uuid::now_v7().to_string()));
    assert_eq!(send(&app, &desk, FIREFOX, ip, "DELETE", LIST, None).await.0, StatusCode::OK);
    for gone in [&phone, &unseen] {
        assert_eq!(send(&app, gone, IPHONE, ip, "GET", PROFILE, None).await.0, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(send(&app, &desk, FIREFOX, ip, "GET", LIST, None).await.1.as_array().unwrap().len(), 1);
    // A second time works too, and new sign-ins count as usual.
    assert_eq!(send(&app, &desk, FIREFOX, ip, "DELETE", LIST, None).await.0, StatusCode::OK);
    let again = sign_in(&app, &email, IPHONE, ip).await;
    assert_eq!(send(&app, &again, IPHONE, ip, "GET", LIST, None).await.1.as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn older_tokens_go_on_and_get_their_row() {
    let state = common::test_app_state().await;
    let app = build_router(state.clone());
    let (id, _) = customer(&state.db).await;
    let ip = [203, 0, 113, 24];
    let before = token(&state, id, Some(Uuid::now_v7().to_string()));
    let (status, list) = send(&app, &before, FIREFOX, ip, "GET", LIST, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!((list[0]["current"].clone(), list[0]["method"].clone()), (json!(true), Value::Null));

    // Without an id of its own it can't be told apart, so signing out ends all.
    let nameless = token(&state, id, None);
    assert_eq!(send(&app, &nameless, FIREFOX, ip, "POST", "/api/auth/logout", None).await.0, StatusCode::OK);
    for t in [&nameless, &before] {
        assert_eq!(send(&app, t, FIREFOX, ip, "GET", PROFILE, None).await.0, StatusCode::UNAUTHORIZED);
    }
}

#[tokio::test]
async fn support_is_seen_but_sees_nothing() {
    let state = common::test_app_state().await;
    let app = build_router(state.clone());
    let (id, email) = customer(&state.db).await;
    let ip = [203, 0, 113, 25];
    let own = sign_in(&app, &email, FIREFOX, ip).await;
    let support = token(&state, id, Some(format!("impersonate:{}:{}", Uuid::now_v7(), Uuid::now_v7())));
    assert_eq!(send(&app, &support, IPHONE, B, "GET", PROFILE, None).await.0, StatusCode::OK);
    assert_eq!(send(&app, &support, IPHONE, B, "GET", LIST, None).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&app, &support, IPHONE, B, "DELETE", LIST, None).await.0, StatusCode::FORBIDDEN);

    let (_, list) = send(&app, &own, FIREFOX, ip, "GET", LIST, None).await;
    let theirs = list.as_array().unwrap().iter().find(|s| s["method"] == "support").unwrap();
    assert_eq!((&theirs["ip"], &theirs["browser"]), (&Value::Null, &Value::Null));

    // Staff leaving does not sign the customer out.
    assert_eq!(send(&app, &support, IPHONE, B, "POST", "/api/auth/logout", None).await.0, StatusCode::OK);
    assert_eq!(send(&app, &support, IPHONE, B, "GET", PROFILE, None).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(send(&app, &own, FIREFOX, ip, "GET", PROFILE, None).await.0, StatusCode::OK);
}

#[tokio::test]
async fn a_live_ticket_ends_with_its_session() {
    let state = common::test_app_state().await;
    let app = build_router(state.clone());
    let (_, email) = customer(&state.db).await;
    let ip = [203, 0, 113, 26];
    let own = sign_in(&app, &email, FIREFOX, ip).await;
    let (status, body) = send(&app, &own, FIREFOX, ip, "POST", "/api/auth/sse-ticket", None).await;
    assert_eq!(status, StatusCode::OK);
    let ticket = body["ticket"].as_str().unwrap();
    assert_eq!(send(&app, &own, FIREFOX, ip, "POST", "/api/auth/logout", None).await.0, StatusCode::OK);
    let uri = format!("/api/storefront/tickets/{}/events?ticket={ticket}", Uuid::now_v7());
    assert_eq!(send(&app, "", FIREFOX, ip, "GET", &uri, None).await.0, StatusCode::UNAUTHORIZED);
}
